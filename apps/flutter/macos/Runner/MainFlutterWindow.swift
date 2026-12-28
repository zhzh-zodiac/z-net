import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  private static let defaultContentSize = NSSize(width: 1200, height: 760)
  private static let minContentSize = NSSize(width: 720, height: 540)

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    contentViewController = flutterViewController

    if let visible = (screen ?? NSScreen.main)?.visibleFrame {
      fitWindow(to: visible, initial: true)
    }
    NotificationCenter.default.addObserver(
      self, selector: #selector(screenChanged(_:)),
      name: NSWindow.didChangeScreenNotification, object: self)
    NotificationCenter.default.addObserver(
      self, selector: #selector(screenChanged(_:)),
      name: NSApplication.didChangeScreenParametersNotification, object: nil)

    RegisterGeneratedPlugins(registry: flutterViewController)
    super.awakeFromNib()
  }

  @objc private func screenChanged(_ notification: Notification) {
    guard !styleMask.contains(.fullScreen), let visible = screen?.visibleFrame else { return }
    fitWindow(to: visible, initial: false)
  }

  func fitWindow(to visible: NSRect, initial: Bool) {
    let available = visible.insetBy(dx: 16, dy: 16)
    // AppKit applies contentMinSize inside the title bar and window borders.
    let limit = contentRect(forFrameRect: available).size
    guard limit.width > 0, limit.height > 0 else { return }
    contentMinSize = NSSize(
      width: min(Self.minContentSize.width, limit.width),
      height: min(Self.minContentSize.height, limit.height))

    // Leave user-sized windows alone unless the new display is too small.
    if !initial && frame.width <= visible.width && frame.height <= visible.height {
      return
    }
    let requested = initial
      ? frameRect(forContentRect: NSRect(origin: .zero, size: Self.defaultContentSize))
      : frame
    let width = min(requested.width, available.width)
    let height = min(requested.height, available.height)
    let target = NSRect(
      x: visible.midX - width / 2, y: visible.midY - height / 2,
      width: width, height: height)
    setFrame(target, display: true)
  }
}

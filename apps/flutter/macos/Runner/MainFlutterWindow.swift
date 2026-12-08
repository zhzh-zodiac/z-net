import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  private static let defaultContentSize = NSSize(width: 1200, height: 760)
  private static let minContentSize = NSSize(width: 720, height: 540)

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    self.contentViewController = flutterViewController
    self.contentMinSize = Self.minContentSize

    var targetFrame = self.frameRect(
      forContentRect: NSRect(origin: .zero, size: Self.defaultContentSize)
    )
    if let visibleFrame = (self.screen ?? NSScreen.main)?.visibleFrame {
      let maxWidth = max(Self.minContentSize.width, visibleFrame.width - 32)
      let maxHeight = max(Self.minContentSize.height, visibleFrame.height - 32)
      targetFrame.size.width = min(targetFrame.size.width, maxWidth)
      targetFrame.size.height = min(targetFrame.size.height, maxHeight)
      targetFrame.origin.x =
        visibleFrame.origin.x + (visibleFrame.width - targetFrame.size.width) / 2
      targetFrame.origin.y =
        visibleFrame.origin.y + (visibleFrame.height - targetFrame.size.height) / 2
    }
    self.setFrame(targetFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)

    super.awakeFromNib()
  }
}

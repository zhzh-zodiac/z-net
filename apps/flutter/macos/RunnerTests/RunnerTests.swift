import Cocoa
import XCTest
@testable import z_net

@MainActor
class RunnerTests: XCTestCase {
  private func makeWindow() -> MainFlutterWindow {
    MainFlutterWindow(
      contentRect: NSRect(x: 0, y: 0, width: 1200, height: 760),
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered, defer: true)
  }

  func testSmallWorkAreaIncludesTitleBarAndMargins() {
    let window = makeWindow()
    let visible = NSRect(x: 0, y: 0, width: 720, height: 540)
    window.fitWindow(to: visible, initial: true)
    XCTAssertEqual(window.frame.size, NSSize(width: 688, height: 508))
    let minimum = window.frameRect(
      forContentRect: NSRect(origin: .zero, size: window.contentMinSize))
    XCTAssertLessThanOrEqual(minimum.height, 508)
    XCTAssertLessThanOrEqual(minimum.width, 688)
  }

  func testScreenChangeRecomputesMinimumAndKeepsUsableSize() {
    let window = makeWindow()
    let large = NSRect(x: 0, y: 0, width: 1920, height: 1040)
    window.fitWindow(to: large, initial: true)
    XCTAssertEqual(window.contentRect(forFrameRect: window.frame).size,
                   NSSize(width: 1200, height: 760))
    XCTAssertEqual(window.frame.midX, large.midX, accuracy: 1)
    XCTAssertEqual(window.frame.midY, large.midY, accuracy: 1)
    let small = NSRect(x: 0, y: 0, width: 1024, height: 560)
    window.fitWindow(to: small, initial: false)
    XCTAssertEqual(window.frame.height, 528)
    XCTAssertEqual(window.frame.width, 992)
    window.fitWindow(to: large, initial: false)
    XCTAssertEqual(window.contentMinSize, NSSize(width: 720, height: 540))
    window.setContentSize(NSSize(width: 840, height: 610))
    let before = window.frame
    window.fitWindow(to: large, initial: false)
    XCTAssertEqual(window.frame, before)
  }

  func testCloseAndReopenKeepFlutterWindow() throws {
    let delegate = try XCTUnwrap(NSApp.delegate as? AppDelegate)
    let window = try XCTUnwrap(delegate.mainFlutterWindow)
    let view = try XCTUnwrap(window.contentViewController)
    XCTAssertFalse(delegate.applicationShouldTerminateAfterLastWindowClosed(NSApp))
    let shortcuts = try XCTUnwrap(NSApp.mainMenu).items.flatMap { $0.submenu?.items ?? [] }
    XCTAssertTrue(shortcuts.contains { $0.keyEquivalent == "w" && $0.action == #selector(NSWindow.performClose(_:)) })
    XCTAssertTrue(shortcuts.contains { $0.keyEquivalent == "q" && $0.action == #selector(NSApplication.terminate(_:)) })
    delegate.showMainWindow()
    window.performClose(nil)
    XCTAssertFalse(window.isVisible)
    XCTAssertFalse(delegate.applicationShouldHandleReopen(NSApp, hasVisibleWindows: false))
    XCTAssertTrue(window.isVisible)
    XCTAssertTrue(delegate.mainFlutterWindow?.contentViewController === view)
    let status = try XCTUnwrap(delegate.statusMenu)
    let menu = NSMenu()
    status.menuNeedsUpdate(menu)
    let open = try XCTUnwrap(menu.items.firstIndex { $0.title == "打开主窗口" })
    window.performClose(nil)
    menu.performActionForItem(at: open)
    XCTAssertTrue(window.isVisible)
    XCTAssertTrue(menu.items.contains { $0.title == "退出 z-net" && $0.keyEquivalent == "q" })
  }

  func testSessionEndDoesNotIncludeOrdinaryQuit() {
    for event in [kAEShutDown, kAERestart, kAEReallyLogOut, kAELogOut] {
      XCTAssertTrue(AppDelegate.endingSession(event))
    }
    XCTAssertFalse(AppDelegate.endingSession(nil))
    XCTAssertFalse(AppDelegate.endingSession(kAEQuitAll))
  }
}

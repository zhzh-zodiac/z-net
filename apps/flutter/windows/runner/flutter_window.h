#ifndef RUNNER_FLUTTER_WINDOW_H_
#define RUNNER_FLUTTER_WINDOW_H_

#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <shellapi.h>

#include <memory>

#include "win32_window.h"

// A window that does nothing but host a Flutter view.
class FlutterWindow : public Win32Window {
 public:
  // Creates a new FlutterWindow hosting a Flutter view running |project|.
  explicit FlutterWindow(const flutter::DartProject& project);
  virtual ~FlutterWindow();

 protected:
  // Win32Window:
  bool OnCreate() override;
  void OnDestroy() override;
  LRESULT MessageHandler(HWND window, UINT const message, WPARAM const wparam,
                         LPARAM const lparam) noexcept override;

 private:
  // Restores the saved window bounds, or centers the window on the primary
  // monitor's work area when nothing valid is saved.
  void RestoreWindowPlacement();

  // Persists the window's normal desktop bounds so a minimized / maximized
  // window still remembers where to come back to.
  void SaveWindowPlacement();

  void RestoreFromTray(HWND hwnd);
  void ShowTrayMenu(HWND hwnd);

  NOTIFYICONDATAW tray_icon_{};
  bool tray_icon_added_ = false;
  bool allow_close_ = false;
  bool tray_hint_shown_ = false;

  // The project to run.
  flutter::DartProject project_;

  // The Flutter instance hosted by this window.
  std::unique_ptr<flutter::FlutterViewController> flutter_controller_;
};

#endif  // RUNNER_FLUTTER_WINDOW_H_

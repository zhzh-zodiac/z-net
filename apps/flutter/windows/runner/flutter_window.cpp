#include "flutter_window.h"

#include <windows.h>
#include <shellapi.h>

#include <flutter_windows.h>

#include <cwchar>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>

#include "flutter/generated_plugin_registrant.h"
#include "resource.h"
#include "window_geometry.h"

namespace {

constexpr UINT kTrayCallbackMessage = WM_APP + 1;
constexpr UINT kRestoreWindowMessage = WM_APP + 2;
constexpr UINT kFitWindowMessage = WM_APP + 3;
constexpr UINT kShowWindowMenuItem = 1;
constexpr UINT kExitMenuItem = 2;

constexpr const wchar_t kStateDirName[] = L"\\z-net";
constexpr const wchar_t kStateFileName[] = L"\\window_state.txt";

// Returns `%APPDATA%\z-net\window_state.txt`, creating the parent directory if
// needed. Empty on failure.
std::filesystem::path WindowStatePath() {
  wchar_t appdata[MAX_PATH] = {};
  const DWORD len = GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH);
  if (len == 0 || len >= MAX_PATH) {
    return {};
  }
  std::wstring dir(appdata, len);
  dir += kStateDirName;
  CreateDirectoryW(dir.c_str(), nullptr);
  return dir + kStateFileName;
}

window_geometry::Bounds BoundsOf(const RECT& rect) {
  return {
      rect.left, rect.top, {rect.right - rect.left, rect.bottom - rect.top}};
}

UINT MonitorDpi(HMONITOR monitor) {
  const UINT dpi = FlutterDesktopGetDpiForMonitor(monitor);
  return dpi == 0 ? 96 : dpi;
}

using window_geometry::Placement;

void PlaceWindow(HWND hwnd, Placement reason) {
  if (IsIconic(hwnd) || IsZoomed(hwnd)) {
    return;
  }
  const auto monitor =
      reason == Placement::kStartup
          ? MonitorFromPoint(POINT{0, 0}, MONITOR_DEFAULTTOPRIMARY)
          : MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
  MONITORINFO info{};
  info.cbSize = sizeof(info);
  RECT rect{};
  if (!GetMonitorInfoW(monitor, &info) || !GetWindowRect(hwnd, &rect)) {
    return;
  }
  const auto work = BoundsOf(info.rcWork);
  if (work.size.width <= 0 || work.size.height <= 0) {
    return;
  }
  auto current = BoundsOf(rect);
  if (reason == Placement::kStartup) {
    std::ifstream state(WindowStatePath());
    current.size = window_geometry::Scale(
        window_geometry::ReadPreference(state), 96, MonitorDpi(monitor));
  }
  if (auto target = window_geometry::Plan(work, current, reason)) {
    SetWindowPos(hwnd, nullptr, target->x, target->y, target->size.width,
                 target->size.height, SWP_NOZORDER | SWP_NOACTIVATE);
  }
}

void SaveUserSize(HWND hwnd) {
  RECT rect{};
  if (IsIconic(hwnd) || IsZoomed(hwnd) || !GetWindowRect(hwnd, &rect)) {
    return;
  }
  const auto monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
  const auto size = window_geometry::Scale(BoundsOf(rect).size,
                                           MonitorDpi(monitor), 96);
  if (window_geometry::ValidPreference(size)) {
    std::ofstream state(WindowStatePath());
    state << "dip " << size.width << ' ' << size.height << '\n';
  }
}

}  // namespace

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  // Place the window before the Flutter view is created so the initial surface
  // already has the final size (no resize flash, no extra surface churn).
  PlaceWindow(GetHandle(), Placement::kStartup);

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  tray_icon_.cbSize = static_cast<DWORD>(sizeof(tray_icon_));
  tray_icon_.hWnd = GetHandle();
  tray_icon_.uID = 1;
  tray_icon_.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
  tray_icon_.uCallbackMessage = kTrayCallbackMessage;
  tray_icon_.hIcon = LoadIcon(GetModuleHandle(nullptr),
                              MAKEINTRESOURCE(IDI_APP_ICON));
  wcscpy_s(tray_icon_.szTip, L"z-net");
  tray_icon_added_ = Shell_NotifyIconW(NIM_ADD, &tray_icon_) != FALSE;

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  if (tray_icon_added_) {
    Shell_NotifyIconW(NIM_DELETE, &tray_icon_);
    tray_icon_added_ = false;
  }

  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

void FlutterWindow::RestoreFromTray(HWND hwnd) {
  ShowWindow(hwnd, IsIconic(hwnd) ? SW_RESTORE : SW_SHOW);
  PlaceWindow(hwnd, Placement::kRestore);
  SetForegroundWindow(hwnd);
}

void FlutterWindow::ShowTrayMenu(HWND hwnd) {
  HMENU menu = CreatePopupMenu();
  if (menu == nullptr) {
    return;
  }

  AppendMenuW(menu, MF_STRING, kShowWindowMenuItem,
              L"\u663e\u793a\u4e3b\u7a97\u53e3");
  AppendMenuW(menu, MF_STRING, kExitMenuItem,
              L"\u9000\u51fa z-net\uff08\u8fd8\u539f\u7f51\u7edc\uff09");

  POINT cursor{};
  if (GetCursorPos(&cursor)) {
    SetForegroundWindow(hwnd);
    const UINT command = static_cast<UINT>(TrackPopupMenu(
        menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, cursor.x, cursor.y, 0, hwnd,
        nullptr));
    if (command == kShowWindowMenuItem) {
      RestoreFromTray(hwnd);
    } else if (command == kExitMenuItem) {
      allow_close_ = true;
      PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
  }

  DestroyMenu(menu);
  PostMessageW(hwnd, WM_NULL, 0, 0);
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  // Let Win32 apply the suggested DPI rectangle before checking the new
  // work area. Never pull the window away from a drag in progress.
  switch (message) {
    case WM_ENTERSIZEMOVE:
      in_size_move_ = true;
      break;
    case WM_SIZING:
      user_resized_ = true;
      break;
    case WM_EXITSIZEMOVE:
      in_size_move_ = false;
      if (user_resized_) {
        SaveUserSize(hwnd);
        user_resized_ = false;
      }
      break;
    case WM_DISPLAYCHANGE:
    case WM_DPICHANGED:
      display_changed_ = true;
      break;
    case WM_SETTINGCHANGE:
      if (wparam == SPI_SETWORKAREA) {
        display_changed_ = true;
      }
      break;
    case kFitWindowMessage:
      if (display_changed_ && !in_size_move_ && !IsIconic(hwnd) &&
          !IsZoomed(hwnd)) {
        display_changed_ = false;
        PlaceWindow(hwnd, Placement::kDisplayChange);
      }
      return 0;
  }
  if (display_changed_ && !in_size_move_ &&
      (message == WM_DISPLAYCHANGE || message == WM_DPICHANGED ||
       message == WM_SETTINGCHANGE || message == WM_EXITSIZEMOVE ||
       (message == WM_SIZE && wparam == SIZE_RESTORED))) {
    PostMessageW(hwnd, kFitWindowMessage, 0, 0);
  }

  // Handle close before Flutter or the base window can destroy the runner.
  if (message == WM_CLOSE && !allow_close_ && tray_icon_added_) {
    ShowWindow(hwnd, SW_HIDE);
    return 0;
  }

  if (message == kTrayCallbackMessage) {
    switch (LOWORD(lparam)) {
      case WM_LBUTTONUP:
      case WM_LBUTTONDBLCLK:
        RestoreFromTray(hwnd);
        break;
      case WM_RBUTTONUP:
      case WM_CONTEXTMENU:
        ShowTrayMenu(hwnd);
        break;
    }
    return 0;
  }

  if (message == kRestoreWindowMessage) {
    RestoreFromTray(hwnd);
    return 0;
  }

  if (message == WM_QUERYENDSESSION) {
    allow_close_ = true;
  } else if (message == WM_ENDSESSION) {
    allow_close_ = wparam != FALSE;
  }

  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}

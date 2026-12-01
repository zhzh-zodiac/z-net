#include "flutter_window.h"

#include <windows.h>
#include <shellapi.h>

#include <cstdio>
#include <cwchar>
#include <optional>
#include <string>

#include "flutter/generated_plugin_registrant.h"
#include "resource.h"

namespace {

// Bounds smaller than this are treated as corrupt and ignored, so a bad state
// file can never make the window unrecoverably tiny.
constexpr LONG kMinWindowWidth = 600;
constexpr LONG kMinWindowHeight = 450;
constexpr UINT kTrayCallbackMessage = WM_APP + 1;
constexpr UINT kRestoreWindowMessage = WM_APP + 2;
constexpr UINT kShowWindowMenuItem = 1;
constexpr UINT kExitMenuItem = 2;

constexpr const wchar_t kStateDirName[] = L"\\z-net";
constexpr const wchar_t kStateFileName[] = L"\\window_state.txt";

// Returns `%APPDATA%\z-net\window_state.txt`, creating the parent directory if
// needed. Empty on failure.
std::wstring WindowStatePath() {
  wchar_t appdata[MAX_PATH] = {};
  const DWORD len = GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH);
  if (len == 0 || len >= MAX_PATH) {
    return std::wstring();
  }
  std::wstring dir(appdata, len);
  dir += kStateDirName;
  CreateDirectoryW(dir.c_str(), nullptr);
  return dir + kStateFileName;
}

bool LoadSavedRect(RECT* out) {
  const std::wstring path = WindowStatePath();
  if (path.empty()) {
    return false;
  }
  HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                            nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    return false;
  }
  wchar_t buffer[128] = {};
  DWORD read = 0;
  const DWORD bytes_to_read =
      static_cast<DWORD>((sizeof(buffer) / sizeof(wchar_t)) - 1) *
      static_cast<DWORD>(sizeof(wchar_t));
  const BOOL ok = ReadFile(file, buffer, bytes_to_read, &read, nullptr);
  CloseHandle(file);
  if (!ok || read == 0) {
    return false;
  }
  buffer[read / sizeof(wchar_t)] = L'\0';

  LONG values[4] = {};
  const wchar_t* cursor = buffer;
  for (LONG& value : values) {
    wchar_t* end = nullptr;
    const long parsed = std::wcstol(cursor, &end, 10);
    if (end == cursor) {
      return false;
    }
    value = static_cast<LONG>(parsed);
    cursor = end;
  }
  out->left = values[0];
  out->top = values[1];
  out->right = values[2];
  out->bottom = values[3];
  return true;
}

void SaveRect(const RECT& rect) {
  const std::wstring path = WindowStatePath();
  if (path.empty()) {
    return;
  }
  wchar_t text[128] = {};
  const int length =
      swprintf_s(text, sizeof(text) / sizeof(wchar_t), L"%ld %ld %ld %ld\n",
                 static_cast<long>(rect.left), static_cast<long>(rect.top),
                 static_cast<long>(rect.right), static_cast<long>(rect.bottom));
  if (length <= 0) {
    return;
  }
  HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    return;
  }
  DWORD written = 0;
  const DWORD bytes = static_cast<DWORD>(length) *
                      static_cast<DWORD>(sizeof(wchar_t));
  WriteFile(file, text, bytes, &written, nullptr);
  CloseHandle(file);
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
  RestoreWindowPlacement();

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

void FlutterWindow::RestoreWindowPlacement() {
  HWND handle = GetHandle();
  if (handle == nullptr) {
    return;
  }

  RECT saved{};
  if (LoadSavedRect(&saved)) {
    const LONG width = saved.right - saved.left;
    const LONG height = saved.bottom - saved.top;
    const bool usable_size =
        width >= kMinWindowWidth && height >= kMinWindowHeight;
    const bool on_monitor =
        MonitorFromRect(&saved, MONITOR_DEFAULTTONULL) != nullptr;
    if (usable_size && on_monitor) {
      SetWindowPos(handle, nullptr, saved.left, saved.top, width, height,
                   SWP_NOZORDER | SWP_NOACTIVATE);
      return;
    }
  }

  // First launch, corrupt state, or the remembered monitor is gone: center on
  // the primary monitor's work area (physical pixels, DPI-safe).
  RECT work{};
  if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0)) {
    return;
  }
  RECT current{};
  if (!GetWindowRect(handle, &current)) {
    return;
  }
  const LONG window_width = current.right - current.left;
  const LONG window_height = current.bottom - current.top;
  LONG x = work.left + (work.right - work.left - window_width) / 2;
  LONG y = work.top + (work.bottom - work.top - window_height) / 2;
  if (x < work.left) {
    x = work.left;
  }
  if (y < work.top) {
    y = work.top;
  }
  SetWindowPos(handle, nullptr, x, y, 0, 0,
               SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOSIZE);
}

void FlutterWindow::SaveWindowPlacement() {
  HWND handle = GetHandle();
  if (handle == nullptr) {
    return;
  }
  // `rcNormalPosition` is the true desktop bounds even when the window is
  // minimized or maximized at close time.
  WINDOWPLACEMENT placement{};
  placement.length = static_cast<UINT>(sizeof(placement));
  if (!GetWindowPlacement(handle, &placement)) {
    return;
  }
  SaveRect(placement.rcNormalPosition);
}

void FlutterWindow::OnDestroy() {
  SaveWindowPlacement();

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
  ShowWindow(hwnd, SW_SHOW);
  ShowWindow(hwnd, SW_RESTORE);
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
  // Handle close before Flutter or the base window can destroy the runner.
  if (message == WM_CLOSE && !allow_close_ && tray_icon_added_) {
    SaveWindowPlacement();
    ShowWindow(hwnd, SW_HIDE);
    if (!tray_hint_shown_) {
      NOTIFYICONDATAW balloon = tray_icon_;
      balloon.uFlags = NIF_INFO;
      balloon.dwInfoFlags = NIIF_INFO;
      wcscpy_s(balloon.szInfoTitle, L"z-net");
      wcscpy_s(balloon.szInfo,
               L"\u5df2\u6700\u5c0f\u5316\u5230\u7cfb\u7edf\u6258\u76d8\uff0c"
               L"\u7f51\u7edc\u63a5\u7ba1\u4ecd\u5728\u540e\u53f0\u8fd0\u884c\u3002"
               L"\u53f3\u952e\u6258\u76d8\u56fe\u6807\u53ef\u9000\u51fa\u3002");
      Shell_NotifyIconW(NIM_MODIFY, &balloon);
      tray_hint_shown_ = true;
    }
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

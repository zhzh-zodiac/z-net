#ifndef RUNNER_WINDOW_GEOMETRY_H_
#define RUNNER_WINDOW_GEOMETRY_H_

#include <algorithm>
#include <istream>
#include <optional>
#include <string>

namespace window_geometry {

struct Size {
  long width;
  long height;
};

struct Bounds {
  long x;
  long y;
  Size size;
};

constexpr Size kDefaultSize{1200, 760};

inline bool ValidPreference(Size size) {
  return size.width >= 600 && size.height >= 450 && size.width <= 32767 &&
         size.height <= 32767;
}

// Old files contain four UTF-16 coordinates without a DPI. They cannot
// reliably be converted to logical units on a different display.
inline Size ReadPreference(std::istream& input) {
  std::string format;
  Size size{};
  input.width(4);
  if (input >> format >> size.width >> size.height && format == "dip" &&
      ValidPreference(size) && (input >> std::ws).eof()) {
    return size;
  }
  return kDefaultSize;
}

inline Size Scale(Size size, unsigned from, unsigned to) {
  const auto convert = [from, to](long value) {
    return static_cast<long>((static_cast<long long>(value) * to + from / 2) /
                             from);
  };
  return {convert(size.width), convert(size.height)};
}

// Work area, requested size and result are all in physical screen pixels.
inline Bounds Center(Bounds work, Size requested) {
  const auto fit = [](long value, long available) {
    const auto limit = static_cast<long>(available * 85LL / 100);
    return std::min(value, std::max(1L, limit));
  };
  const long width = fit(requested.width, work.size.width);
  const long height = fit(requested.height, work.size.height);
  return {work.x + (work.size.width - width) / 2,
          work.y + (work.size.height - height) / 2,
          {width, height}};
}

inline bool Fits(Bounds work, Bounds window) {
  return window.x >= work.x && window.y >= work.y &&
         window.x + window.size.width <= work.x + work.size.width &&
         window.y + window.size.height <= work.y + work.size.height;
}

enum class Placement { kStartup, kDisplayChange, kRestore };

// Returning no bounds preserves deliberate moves and resizes on tray restore.
inline std::optional<Bounds> Plan(Bounds work, Bounds window,
                                  Placement reason) {
  const auto target = Center(work, window.size);
  if (reason == Placement::kStartup || !Fits(work, window)) {
    return target;
  }
  if (reason == Placement::kDisplayChange &&
      (target.size.width != window.size.width ||
       target.size.height != window.size.height)) {
    return target;
  }
  return std::nullopt;
}

}  // namespace window_geometry

#endif  // RUNNER_WINDOW_GEOMETRY_H_

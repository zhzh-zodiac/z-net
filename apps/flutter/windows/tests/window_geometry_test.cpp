#include "../runner/window_geometry.h"

#include <cassert>
#include <sstream>

namespace wg = window_geometry;
using wg::Placement;

int main() {
  const wg::Bounds desktop{0, 0, {1920, 1040}};
  const auto initial =
      wg::Plan(desktop, {10, 10, wg::kDefaultSize}, Placement::kStartup);
  assert(initial && initial->x == 360 && initial->y == 140);
  assert(initial->size.width == 1200 && initial->size.height == 760);

  // A previous screen's absolute pixel coordinates have no known DPI.
  const char16_t legacy[] = u"285 160 2100 1320\n";
  std::istringstream old_file(
      std::string(reinterpret_cast<const char*>(legacy), sizeof(legacy)));
  assert(wg::ReadPreference(old_file).width == 1200);
  for (const auto* invalid :
       {"", "285 160 2100 1320", "dip 599 760", "dip 850 -1",
        "dip 99999999999 500", "dip 900 700 1", "dip 1200"}) {
    std::istringstream file(invalid);
    const auto size = wg::ReadPreference(file);
    assert(size.width == 1200 && size.height == 760);
  }
  std::istringstream file("dip 960 640\r\n");
  const auto custom = wg::ReadPreference(file);
  assert(custom.width == 960 && custom.height == 640);
  const auto logical = wg::Scale({1440, 960}, 144, 96);
  assert(logical.width == custom.width && logical.height == custom.height);
  const auto scaled = wg::Scale(logical, 96, 120);
  assert(scaled.width == 1200 && scaled.height == 800);
  const auto reopened =
      wg::Plan(desktop, {45, 72, scaled}, Placement::kStartup);
  assert(reopened && reopened->x == 360 && reopened->y == 120);

  // At 150% scaling the default would be 1800x1140 on a 1920x1040 work area.
  const auto large = wg::Scale(wg::kDefaultSize, 96, 144);
  const auto fitted = wg::Plan(desktop, {0, 0, large}, Placement::kStartup);
  assert(fitted && fitted->x == 144 && fitted->y == 78);
  assert(fitted->size.width == 1632 && fitted->size.height == 884);

  const wg::Bounds moved{20, 12, {1800, 1000}};
  assert(!wg::Plan(desktop, moved, Placement::kRestore));
  const auto resized = wg::Plan(desktop, moved, Placement::kDisplayChange);
  assert(resized && resized->x == 144 && resized->y == 78);
  assert(!wg::Plan(desktop, *fitted, Placement::kDisplayChange));

  // Tray restore after a monitor was removed, or only part remains visible.
  for (long x : {-2500, -1, 961, 3000}) {
    auto result = wg::Plan(desktop, {x, 160, custom}, Placement::kRestore);
    assert(result && result->x == 480 && result->y == 200);
  }
  auto oversized =
      wg::Plan(desktop, {285, 160, {1815, 1160}}, Placement::kRestore);
  assert(oversized && oversized->x == 144 && oversized->y == 78);
  const wg::Bounds secondary{-1600, 40, {1600, 860}};
  auto restored = wg::Plan(secondary, {-900, 0, custom}, Placement::kRestore);
  assert(restored && restored->x == -1280 && restored->y == 150);

  for (const auto work :
       {desktop, secondary, wg::Bounds{48, -740, {1317, 696}}}) {
    for (unsigned dpi : {96u, 120u, 144u, 168u, 192u, 240u}) {
      auto target = wg::Center(work, wg::Scale(wg::kDefaultSize, 96, dpi));
      assert(wg::Fits(work, target));
      assert(target.size.width * 100 <= work.size.width * 85);
      assert(target.size.height * 100 <= work.size.height * 85);
      assert(target.x == work.x + (work.size.width - target.size.width) / 2);
      assert(target.y == work.y + (work.size.height - target.size.height) / 2);
    }
  }
}

#ifndef SYMBIAN_SYNC_SHARE_SETTINGS_H_
#define SYMBIAN_SYNC_SHARE_SETTINGS_H_

#include <string>
#include <string_view>

#include "absl/status/statusor.h"

namespace direct {

inline constexpr char kDefaultShare[] = "E:\\SyncthingShare\\";
inline constexpr char kOldShare[] = "C:\\SyncthingShare\\";
inline constexpr size_t kMaxShareName = 64;

inline absl::StatusOr<std::string> SharePath(std::string path) {
  // The keyboard offers only persistent user drives and a restricted ASCII
  // alphabet. Apply the same rules to a saved path before scanning it.
  if (path.size() < 4 || path[1] != ':' || path[2] != '\\' ||
      (path[0] != 'C' && path[0] != 'E' && path[0] != 'F')) {
    return absl::InvalidArgumentError("Choose a folder on C, E or F");
  }
  if (path.back() != '\\') path += '\\';
  if (path.size() > kMaxShareName + 4)
    return absl::InvalidArgumentError("Folder path too long");
  std::string lower = path;
  for (size_t i = 3; i < path.size(); ++i) {
    char& c = lower[i];
    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') &&
        std::string_view("\\ -_.").find(c) == std::string_view::npos)
      return absl::InvalidArgumentError("Invalid folder character");
  }
  for (size_t pos = 3; pos < lower.size();) {
    const auto end = lower.find('\\', pos);
    const auto part = std::string_view(lower).substr(pos, end - pos);
    if (part.empty() || part.front() == '.' || part.front() == ' ' ||
        part.back() == '.' || part.back() == ' ')
      return absl::InvalidArgumentError("Check folder name");
    if (part == "syncthingconfig" || part == "private" || part == "sys" ||
        part == "system" || part == "resource" || part.starts_with("syncth~") ||
        lower == "C:\\data\\")
      return absl::InvalidArgumentError("Choose a separate folder");
    pos = end + 1;
  }
  return path;
}

// Touch targets are shared by drawing, hit testing and the host tests.
class FolderEditor {
 public:
  enum class Page { kClosed, kEdit, kReview };
  Page page = Page::kClosed;
  std::string path, error;
  bool shift = false;

  void Open(std::string current) {
    page = Page::kEdit;
    path = std::move(current);
    if (path.size() > 3 && path.back() == '\\') path.pop_back();
    shift = false;
    error.clear();
  }

  void Back() {
    page = page == Page::kReview ? Page::kEdit : Page::kClosed;
    error.clear();
  }

  template<class Draw>
  void Buttons(int w, int h, Draw draw) const {
    const int foot = h - (h >= 480 ? 64 : 38);
    if (page == Page::kEdit) {
      auto row = [&](int top, int bottom, int index, int count,
                     std::string_view label, bool active = false) {
        draw(index*w/count, top, (index+1)*w/count, bottom, label, active);
      };
      int i = 0;
      for (std::string_view s : {"C:", "E:", "F:"}) {
        row(h/10, h/5, i++, 3, s, path[0] == s[0]);
      }
      const std::string_view keys = shift
          ? "1234567890QWERTYUIOPASDFGHJKL\\ZXCVBNM-_."
          : "1234567890qwertyuiopasdfghjkl\\zxcvbnm-_.";
      const int top = h * 37 / 100;
      auto y = [&](int n) { return top + (foot - top) * n / 5; };
      for (int k = 0; k < 40; ++k)
        row(y(k/10), y(k/10+1), k%10, 10, keys.substr(k, 1));
      i = 0;
      for (std::string_view key : {"Shift", "Space", "Del", "Clear"})
        row(y(4), foot, i++, 4, key, key == "Shift" && shift);
    }
    const bool review = page == Page::kReview;
    draw(0, foot, w/2, h, review ? "Back" : "Cancel", false);
    draw(w/2, foot, w, h, review ? "Save & exit" : "Next", true);
  }

  // Return true only on explicit confirmation of the displayed path.
  bool Tap(int x, int y, int w, int h) {
    if (page == Page::kClosed) return false;
    std::string key;
    Buttons(w, h, [&](int l, int t, int r, int b, std::string_view s, bool) {
      if (x >= l && x < r && y >= t && y < b) key = s;
    });
    if (key.empty()) return false;
    error.clear();
    if (key == "Cancel" || key == "Back") Back();
    else if (key == "Save & exit") return true;
    else if (key == "Next") {
      auto check = SharePath(path);
      if (!check.ok()) error = std::string(check.status().message());
      else page = Page::kReview;
    } else if (key == "Shift") shift = !shift;
    else if (key == "Clear") path.resize(3);
    else if (key == "Del") { if (path.size() > 3) path.pop_back(); }
    else if (key.size() == 2 && key[1] == ':') path[0] = key[0];
    else if (path.size() >= kMaxShareName + 3) error = "Folder path too long";
    else path += key == "Space" ? " " : key;
    return false;
  }
};

}  // namespace direct
#endif

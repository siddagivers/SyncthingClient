#ifndef SYMBIAN_SYNC_CONFIG_FILES_H_
#define SYMBIAN_SYNC_CONFIG_FILES_H_

#include <string>
#include <string_view>

#include "absl/status/statusor.h"

namespace direct {

// Only settings.txt can select the directory. Never load a key or certificate
// from a different installation to fill in an incomplete configuration.
class ConfigFiles {
 public:
  using Reader = absl::StatusOr<std::string> (*)(std::u16string_view);
  explicit ConfigFiles(Reader read) : read_(read) {}

  absl::StatusOr<std::string> ReadSettings() {
    directory_ = uR"(C:\Data\SyncthingConfig\)";
    auto settings = Read(u"settings.txt");
    if (!absl::IsNotFound(settings.status())) return settings;

    directory_ = uR"(C:\SyncthingConfig\)";
    settings = Read(u"settings.txt");
    if (absl::IsNotFound(settings.status())) {
      return absl::NotFoundError(
          R"(Missing settings.txt. Copy the configuration to C:\Data\SyncthingConfig\)");
    }
    return settings;
  }

  absl::StatusOr<std::string> Read(const char16_t* name) const {
    const auto path = directory_ + name;
    auto contents = read_(path);
    if (contents.ok()) return contents;
    const auto& status = contents.status();
    return absl::Status(status.code(), "Cannot read " +
        std::string(path.begin(), path.end()) + " (" + std::string(status.message()) + ")");
  }

  std::string directory() const {
    return std::string(directory_.begin(), directory_.end());
  }

 private:
  Reader read_;
  std::u16string directory_;
};

}  // namespace direct
#endif

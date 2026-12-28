#ifndef SYMBIAN_SYNC_SHARE_STORAGE_H_
#define SYMBIAN_SYNC_SHARE_STORAGE_H_

#include <algorithm>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>

#include <symbian/api/storage/storage.h>
#include "proto/session.h"
#include "share_settings.h"

namespace direct {

inline std::u16string WidePath(std::string_view path) {
  return {path.begin(), path.end()};
}

inline absl::Status StorageError(const absl::Status& status, std::u16string_view path) {
  return absl::Status(status.code(), std::string(path.begin(), path.end()) +
                      " (" + std::string(status.message()) + ")");
}

inline absl::Status EnsureShare(std::u16string_view root) {
  const auto status = symbian::api::storage::CreateDirectories(root);
  if (!status.ok() && !absl::IsAlreadyExists(status)) return StorageError(status, root);
  return absl::OkStatus();
}

inline absl::Status LoadShareState(const std::u16string& root, bep::Index* out) {
  // Session::Run loads state before Scan. Make the parent first, including
  // on reconnect. Only a missing state file is a normal first sync.
  auto ready = EnsureShare(root);
  if (!ready.ok()) return ready;
  const auto path = root + u".symbian-sync-state";
  auto file = symbian::api::storage::ReadOnlyFile::Open(path);
  if (!file.ok()) {
    if (!absl::IsNotFound(file.status())) return StorageError(file.status(), path);
    *out = bep::Index{};
    return absl::OkStatus();
  }
  auto n = file->Size();
  if (!n.ok()) return StorageError(n.status(), path);
  if (*n > 8 * 1024 * 1024) return absl::ResourceExhaustedError("sync state too large");
  std::string data(static_cast<size_t>(*n), '\0');
  for (size_t done = 0; done < data.size();) {
    const auto len = std::min<size_t>(32768, data.size() - done);
    auto r = file->ReadAt(done, std::as_writable_bytes(std::span(data.data()+done, len)));
    if (!r.ok()) return StorageError(r.status(), path);
    if (!*r || *r > len) return absl::DataLossError("short state read");
    done += *r;
  }
  bep::ProtoReader reader(data);
  bep::Index saved;
  if (data.empty() || !bep::DecodeIndex(&reader, &saved) || saved.folder.empty())
    return absl::DataLossError("invalid sync state");
  *out = std::move(saved);
  return absl::OkStatus();
}

}  // namespace direct
#endif

// Exercise the on-phone state loader with the native File Server's distinction
// between a missing parent (-12) and a missing file (-1).
#include "share_storage.h"

#include <cassert>
#include <cstring>
#include <iostream>
#include <optional>
#include <symbian/native_status.h>

namespace {
std::u16string root = u"E:\\SyncthingShare\\";
bool directory = false;
std::optional<std::string> state;
int create_error = 0, open_error = 0, opens = 0;
}

namespace symbian::api::storage {
struct NativeFile {};
absl::Status CreateDirectories(std::u16string_view path) {
  assert(path == root);
  if (create_error) return StatusFromNativeError(create_error, "mkdir");
  directory = true;
  return absl::OkStatus();
}
absl::StatusOr<ReadOnlyFile> ReadOnlyFile::Open(std::u16string_view path) {
  ++opens;
  assert(path == root + u".symbian-sync-state");
  int error = !directory ? -12 : open_error ? open_error : state ? 0 : -1;
  if (error) return StatusFromNativeError(error, "Open read-only file");
  return ReadOnlyFile(new NativeFile);
}
ReadOnlyFile::ReadOnlyFile(ReadOnlyFile&& f) noexcept : native_(f.native_) {
  f.native_ = nullptr;
}
ReadOnlyFile::~ReadOnlyFile() { delete native_; }
absl::StatusOr<std::uint64_t> ReadOnlyFile::Size() const { return state->size(); }
absl::StatusOr<std::size_t> ReadOnlyFile::ReadAt(
    std::uint64_t offset, std::span<std::byte> bytes) const {
  auto n = std::min<size_t>(bytes.size(), state->size()-offset);
  std::memcpy(bytes.data(), state->data()+offset, n);
  return n;
}
}  // namespace symbian::api::storage

static void StorageTests() {
  using namespace direct;
  assert(WidePath(kDefaultShare) == root);
  auto first = symbian::api::storage::ReadOnlyFile::Open(root + u".symbian-sync-state");
  assert(symbian::NativeErrorFromStatus(first.status()) == -12);
  bep::Index index;
  index.folder = "stale";
  assert(LoadShareState(root, &index).ok());
  assert(directory && index.folder.empty());
  assert(LoadShareState(root, &index).ok());
  index.folder = "symbiantest:peer";
  bep::FileInfo file;
  file.name = "incoming.bin";
  index.files.push_back(file);
  bep::ProtoWriter w;
  bep::EncodeIndex(&w, index);
  state.emplace(w.data().begin(), w.data().end());
  const auto saved = *state;
  index = {};
  assert(LoadShareState(root, &index).ok());
  assert(index.folder == "symbiantest:peer" && index.files.at(0).name == "incoming.bin");
  assert(*state == saved);
  open_error = -46;
  assert(!LoadShareState(root, &index).ok());
  assert(index.folder == "symbiantest:peer");
  open_error = 0;
  state = "invalid";
  assert(absl::IsDataLoss(LoadShareState(root, &index)));
  auto before = opens;
  create_error = -18;
  auto s = LoadShareState(root, &index);
  assert(!s.ok() && opens == before && s.message().find(kDefaultShare) != std::string_view::npos);
  create_error = 0;
  directory = false;
  state.reset();
  root = u"F:\\pictures\\test\\";
  assert(LoadShareState(root, &index).ok() && directory);
}

static void EditorTests(int width, int height) {
  using namespace direct;
  FolderEditor edit;
  auto tap = [&](std::string_view label) {
    int x=-1,y=-1;
    edit.Buttons(width,height,[&](int l,int t,int r,int b,std::string_view key,bool){
      assert(l>=0 && t>=0 && r<=width && b<=height && r>l && b>t);
      if (key == label) { x=(l+r)/2; y=(t+b)/2; }
    });
    assert(x>=0);
    return edit.Tap(x,y,width,height);
  };
  edit.Open(kDefaultShare);
  assert(SharePath(edit.path).value() == kDefaultShare);
  assert(!tap("Clear") && !tap("Next") && !edit.error.empty());
  for (auto k : {"F:", "Shift", "N", "Shift", "8", "\\", "a", "b", "Del", "Space", "1"})
    assert(!tap(k));
  assert(edit.path == "F:\\N8\\a 1");
  assert(!tap("Next") && edit.page == FolderEditor::Page::kReview);
  assert(!tap("Back") && edit.page == FolderEditor::Page::kEdit);
  assert(!tap("Next") && tap("Save & exit"));
  assert(SharePath(edit.path).value() == "F:\\N8\\a 1\\");
  edit.Open(kDefaultShare);
  assert(!tap("C:") && !tap("Cancel") && edit.page == FolderEditor::Page::kClosed);
}

int main() {
  for (auto path : {"E:\\", "E:\\..\\x", "E:\\file.", "E:\\a\\\\b", "E:\\a:bad",
                    "Z:\\rom", "C:\\private", "C:\\DATA", "C:\\Data\\SyncthingConfig",
                    "C:\\SyncthingConfig\\subdir", "E:\\a*"})
    assert(!direct::SharePath(path).ok());
  assert(direct::SharePath("C:\\Data\\Sync").ok());
  assert(!direct::SharePath("E:\\" + std::string(65,'a')).ok());
  StorageTests();
  EditorTests(360,640);
  EditorTests(640,360);
  std::cout << "SHARE STORAGE AND SETTINGS TESTS PASSED\n";
}

// Debug: dump the exact Index bytes the harness would send for a folder.
// Usage: dump_index <folder-path>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

#include "proto/bep.h"
#include "proto/session.h"

int main(int argc, char** argv) {
  std::string root = argc > 1 ? argv[1] : "/tmp/opencode/st-test/phone-shared";

  // Mirror FsFolderSource::Scan from host_main.cc exactly.
  bep::Index idx;
  idx.folder = "symbiantest";
  std::int64_t sequence = 0;
  std::error_code ec;
  for (auto& entry :
       std::filesystem::recursive_directory_iterator(root, ec)) {
    if (ec || !entry.is_regular_file()) continue;
    std::string name =
        std::filesystem::relative(entry.path(), root).generic_string();
    if (name == "zzz_new_file.bin") continue;  // keep dump small
    bep::FileInfo f;
    f.name = name;
    f.type = 0;
    f.size = static_cast<std::int64_t>(entry.file_size(ec));
    auto mtime = entry.last_write_time(ec);
    f.modified_s = ec ? 0
                     : std::chrono::duration_cast<std::chrono::seconds>(
                           mtime.time_since_epoch())
                           .count();
    f.block_size = 1024 * 1024;
    f.sequence = ++sequence;
    bep::Counter c;
    c.id = 0xF51ECECD92FC3A0BULL;
    c.value = static_cast<std::uint64_t>(f.modified_s > 0 ? f.modified_s : 1);
    f.version.counters.push_back(c);
    bep::BlockInfo bi;
    bi.hash.assign(32, '\xAA');
    bi.offset = 0;
    bi.size = static_cast<std::int32_t>(f.size);
    f.blocks.push_back(bi);
    idx.files.push_back(std::move(f));
    std::printf("scan: name=%s size=%lld modified_s=%lld\n", name.c_str(),
                (long long)f.size, (long long)f.modified_s);
  }
  idx.last_sequence = sequence;

  bep::ProtoWriter w;
  bep::EncodeIndex(&w, idx);
  std::printf("index bytes (%zu):\n", w.size());
  for (std::size_t i = 0; i < w.size(); ++i) {
    std::printf("%02x%s", w.data()[i], (i % 32 == 31) ? "\n" : " ");
  }
  return 0;
}

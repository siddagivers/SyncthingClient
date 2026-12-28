#ifndef SYMBIAN_SYNC_CAMERA_SCAN_H_
#define SYMBIAN_SYNC_CAMERA_SCAN_H_
#include <atomic>
#include <mutex>
#include <string>
#include <vector>

namespace direct {
// The worker owns ECam and the UI receives a copy of the latest preview.
// No image is stored on disk or sent over the network.
struct ScanJob {
  std::atomic<bool> cancel{false}, done{false};
  std::mutex lock;
  std::vector<unsigned char> preview;
  int width = 0, height = 0;
  std::string device;
  int error = 0;
};
void ScanDevice(ScanJob& job);
}  // namespace direct
#endif

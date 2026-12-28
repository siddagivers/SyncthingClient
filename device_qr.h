#ifndef SYMBIAN_SYNC_DEVICE_QR_H_
#define SYMBIAN_SYNC_DEVICE_QR_H_

#include <cstdint>
#include <string>
#include <string_view>

#include "proto/deviceid.h"
#include "vendor/qrcodegen/qrcodegen.h"
#include "vendor/quirc/quirc.h"

namespace direct {

// Syncthing's QR payload is the canonical public Device ID, without any
// additional URI, configuration, certificate or private key material.
class DeviceQR {
 public:
  bool Set(const std::string& id) {
    code_[0] = 0;
    uint8_t tmp[sizeof(code_)] = {};
    return !bep::ParseDeviceId(id).empty() &&
           qrcodegen_encodeText(id.c_str(), tmp, code_, qrcodegen_Ecc_MEDIUM,
                                1, 5, qrcodegen_Mask_AUTO, true);
  }
  int Size() const { return code_[0] ? qrcodegen_getSize(code_) : 0; }
  bool Black(int x, int y) const { return qrcodegen_getModule(code_, x, y); }

 private:
  uint8_t code_[qrcodegen_BUFFER_LEN_FOR_VERSION(5)] = {};
};

class DeviceScanner {
 public:
  DeviceScanner() = default;
  DeviceScanner(const DeviceScanner&) = delete;
  DeviceScanner& operator=(const DeviceScanner&) = delete;
  ~DeviceScanner() { if (qr_) quirc_destroy(qr_); }

  uint8_t* Begin(int w, int h) {
    if (!qr_ || w < 64 || h < 64 || w > 800 || h > 800) return nullptr;
    if (w != width_ || h != height_) {
      if (quirc_resize(qr_, w, h) < 0) return nullptr;
      width_ = w;
      height_ = h;
    }
    return quirc_begin(qr_, nullptr, nullptr);
  }

  std::string Read() {
    quirc_end(qr_);
    for (int i = 0; i < quirc_count(qr_); ++i) {
      quirc_code code{};
      quirc_data data{};
      quirc_extract(qr_, i, &code);
      if (quirc_decode(&code, &data) != QUIRC_SUCCESS) {
        quirc_flip(&code);
        if (quirc_decode(&code, &data) != QUIRC_SUCCESS) continue;
      }
      if (data.payload_len != 63) continue;
      std::string id(reinterpret_cast<const char*>(data.payload), 63);
      if (!bep::ParseDeviceId(id).empty()) return id;
    }
    return {};
  }

 private:
  quirc* qr_ = quirc_new();
  int width_ = 0, height_ = 0;
};
}  // namespace direct
#endif

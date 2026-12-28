#ifndef SYMBIAN_SYNC_PAIRING_H_
#define SYMBIAN_SYNC_PAIRING_H_

#include "pair_settings.h"
#include "device_qr.h"

namespace direct {

class Pairing {
 public:
  enum class Page { Closed, Creating, Error, Identity, Peer, Camera, Address, Folder, Review };
  enum class Action { None, Exit, Scan, Save };
  Page page = Page::Closed;
  std::string local, error;
  PairSettings fields;
  DeviceQR qr;
  bool configured = false, editable = false, shift = false, edit_port = false;

  void Show(const std::string& id, const std::string& paired = {},
            const PairSettings* saved = nullptr) {
    editable = saved != nullptr;
    if (editable) fields = *saved;
    local = id;
    configured = !paired.empty();
    if (configured) fields.peer = paired;
    qr.Set(id);
    Go(Page::Identity);
  }

  Action Back() {
    switch (page) {
      case Page::Creating: case Page::Error: return Action::Exit;
      case Page::Identity:
        if (!configured) return Action::Exit;
        Go(Page::Closed);
        break;
      case Page::Camera: Go(configured && !editable ? Page::Identity : Page::Peer); break;
      case Page::Peer: Go(Page::Identity); break;
      case Page::Address: Go(Page::Peer); break;
      case Page::Folder: Go(Page::Address); break;
      case Page::Review: Go(Page::Folder); break;
      default: break;
    }
    return Action::None;
  }

  void Scanned(const std::string& id, int code) {
    if (page != Page::Camera) return;
    Back();
    if (id.empty()) error = "Scan failed (" + std::to_string(code) + ")";
    else if (bep::ParseDeviceId(id).empty()) error = "Invalid Device ID";
    else if (id == local) error = "Scan the other device";
    else if (configured && !editable) error = fields.peer == id ? "Paired device matches" : "Different device";
    else {
      fields.peer = id;
      error = "Check ID, then tap Next";
    }
  }

  template<class Draw>
  void Buttons(int w, int h, Draw draw) const {
    const int foot = h - (h >= 480 ? 62 : 38);
    auto row = [&](int top, int bottom, int index, int count,
                   std::string_view label, bool active = false) {
      draw(index*w/count, top, (index+1)*w/count, bottom, label, active);
    };
    if (page == Page::Peer || page == Page::Folder || page == Page::Address) {
      int top = h*40/100;
      if (page == Page::Address) {
        row(h/9, h/4, 0, 3, "IP", !edit_port);
        row(h/9, h/4, 1, 3, "Port", edit_port);
        row(h/9, h/4, 2, 3, "Clear");
      }
      const bool numeric = page == Page::Address;
      std::string_view keys = numeric ? "123456789.0" :
          page == Page::Peer ? "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" :
          shift ? "1234567890QWERTYUIOPASDFGHJKL.ZXCVBNM-_" :
                  "1234567890qwertyuiopasdfghjkl.zxcvbnm-_";
      const int cols = numeric ? 3 : page == Page::Peer ? 8 : 10;
      auto y = [&](int i) { return top + (foot-top)*i/(numeric ? 4 : 5); };
      for (int i = 0; i < static_cast<int>(keys.size()); ++i)
        row(y(i/cols), y(i/cols+1), i%cols, cols, keys.substr(i,1));
      if (numeric) row(y(3), foot, 2, 3, "Del");
      else {
        row(y(4), foot, 0, 3, page == Page::Peer ? "Scan QR" : "Shift", page == Page::Peer || shift);
        row(y(4), foot, 1, 3, "Clear");
        row(y(4), foot, 2, 3, "Del");
      }
    }
    if (page == Page::Creating || page == Page::Error || page == Page::Camera) {
      row(foot, h, 0, 1, page == Page::Camera ? "Cancel" : "Exit");
    } else if (page != Page::Closed) {
      row(foot, h, 0, 2, page == Page::Identity ? (configured ? "Done" : "Exit") : "Back");
      row(foot, h, 1, 2, page == Page::Identity ? (editable ? "Edit setup" : configured ? "Check peer" : "Pair device") :
          page == Page::Review ? "Save & exit" : "Next", true);
    }
  }

  Action Tap(int x, int y, int w, int h) {
    std::string key;
    Buttons(w,h,[&](int l,int t,int r,int b,std::string_view label,bool) {
      if (x>=l && x<r && y>=t && y<b) key = label;
    });
    if (key.empty()) return Action::None;
    error.clear();
    if (key == "Exit" || key == "Cancel" || key == "Back" || key == "Done") return Back();
    if (key == "Pair device" || key == "Edit setup") Go(Page::Peer);
    else if (key == "Scan QR" || key == "Check peer") {
      Go(Page::Camera);
      return Action::Scan;
    } else if (key == "Save & exit") {
      if (fields.Encode(local).ok() && (!configured || editable)) return Action::Save;
      error = "Check the details";
    } else if (key == "Next") {
      if (page == Page::Peer) {
        if (fields.peer == local) error = "Use the other device ID";
        else if (bep::ParseDeviceId(fields.peer).empty()) error = "Check all 8 ID groups";
        else Go(Page::Address);
      } else if (page == Page::Address) {
        if (fields.AddressOk()) Go(Page::Folder);
        else error = "Check IPv4 and port";
      } else if (page == Page::Folder) {
        if (fields.FolderOk()) Go(Page::Review);
        else error = "Enter the folder ID";
      }
    } else if (key == "IP" || key == "Port") edit_port = key == "Port";
    else if (key == "Shift") shift = !shift;
    else {
      auto& text = page == Page::Peer ? fields.peer : page == Page::Folder ?
                   fields.folder : edit_port ? fields.port : fields.host;
      if (key == "Clear") text.clear();
      else if (key == "Del") {
        if (!text.empty()) text.pop_back();
        if (page == Page::Peer && text.ends_with("-")) text.pop_back();
      } else if (key.size() == 1) {
        if (page == Page::Peer && text.size() < 63) {
          if (text.size()%8 == 7) text += '-';
          text += key;
        } else if (page == Page::Address && text.size() < (edit_port ? 5u : 15u)) {
          if (!edit_port || key != ".") text += key;
        } else if (page == Page::Folder && text.size() < 64) text += key;
      }
    }
    return Action::None;
  }
 private:
  void Go(Page next) { page = next; error.clear(); edit_port = shift = false; }
};
}  // namespace direct
#endif

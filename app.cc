// Native Syncthing BEP client for Symbian Anna/Belle ARMv6. Direct mode uses
// the explicit WLAN/TCP/TLS client and unique certificate configuration.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <absl/base/nullability.h>
#include <absl/status/status.h>
#include <absl/time/time.h>
#include <symbian/api/storage/storage.h>
#include <symbian/concurrency/event_executor.h>
#include <symbian/concurrency/worker_executor.h>
#include <symbian/native_status.h>
#include <w32std.h>

#include <e32base.h>
#include <f32file.h>
#include <fbs.h>
#include <memory>
#include "pairing.h"
#include "camera_scan.h"

#include "direct_client.h"
#include "share_storage.h"
#include "proto/deviceid.h"
#include "proto/session.h"
#include "proto/sha256.h"


namespace {

// ---- Configuration ----------------------------------------------------------

// Set once before the worker starts. Saving a different folder takes effect
// on next launch so an in-flight download never changes its destination.
std::string g_share_path = direct::kDefaultShare;
std::string g_share_error;

constexpr int kMaxStatusLines = 160;

using direct::Phase;
std::atomic<Phase> g_connection_state{Phase::kCrypto};

// ---- Thread-safe status queue (worker -> UI) ----------------------------------

class StatusQueue {
 public:
  void Push(std::string line) {
    std::lock_guard<std::mutex> lock(mu_);
    if (lines_.size() >= static_cast<std::size_t>(kMaxStatusLines)) {
      lines_.pop_front();
      ++dropped_;
    }
    lines_.push_back(std::move(line));
  }

  // UI thread: takes all pending lines.
  std::vector<std::string> Drain() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> out;
    out.reserve(lines_.size());
    for (auto& line : lines_) out.push_back(std::move(line));
    lines_.clear();
    if (dropped_ != 0) {
      out.insert(out.begin(),
                 "(... " + std::to_string(dropped_) + " earlier lines dropped)");
      dropped_ = 0;
    }
    return out;
  }

 private:
  std::mutex mu_;
  std::deque<std::string> lines_;
  int dropped_ = 0;
};

// ---- Status sink adapter (session -> queue) ------------------------------------

class QueueSink : public bep::StatusSink {
 public:
  void OnIndexSent() override { g_connection_state.store(Phase::kConnected); }
  explicit QueueSink(StatusQueue* queue) : queue_(queue) {}
  void OnLine(std::string_view line) override { queue_->Push(std::string(line)); }

 private:
  StatusQueue* queue_;
};

// ---- Folder source over the Symbian File Server --------------------------------

class SymbianFolderSource : public bep::FolderSource {
 public:
  explicit SymbianFolderSource(std::u16string root) : root_(std::move(root)) {}
  ~SymbianFolderSource() override { AbortReceive(); }
  absl::Status Scan(std::vector<Entry>* out) override {
    auto s=direct::EnsureShare(root_);if(!s.ok())return s;
    return ScanDir(root_,"",out);
  }
  absl::StatusOr<std::vector<std::uint8_t>> ReadBlock(const std::string& name,std::uint64_t offset,std::uint32_t size) override {
    auto path=ToPath(name);if(!path.ok())return path.status();
    auto file=symbian::api::storage::ReadOnlyFile::Open(*path);if(!file.ok())return file.status();
    auto total=file->Size();if(!total.ok())return total.status();
    if(offset>*total||size>*total-offset)return absl::DataLossError("file shortened");
    std::vector<std::uint8_t> buf(size);
    for(size_t done=0;done<buf.size();){
      auto len=std::min<size_t>(32768,buf.size()-done);
      auto r=file->ReadAt(offset+done,std::span<std::byte>(reinterpret_cast<std::byte*>(buf.data()+done),len));
      if(!r.ok())return r.status();if(!*r||*r>len)return absl::DataLossError("short file read");done+=*r;
    }
    return buf;
  }
  bool CanReceive() const override { return true; }
  absl::Status LoadState(bep::Index* out) override {
    return direct::LoadShareState(root_, out);
  }
  static absl::Status SavePath(std::string_view config_dir, const std::string& path) {
    using namespace symbian::api::storage;
    auto valid = direct::SharePath(path);
    if (!valid.ok()) return valid.status();
    auto status = direct::EnsureShare(direct::WidePath(*valid));
    if (!status.ok()) return status;
    const auto config = direct::WidePath(config_dir);
    status = CreateDirectories(config);
    if (!status.ok() && !absl::IsAlreadyExists(status)) return status;
    const auto dest = config + u"share-path.txt";
    const auto temp = dest + u".tmp";
    {
      auto file = WritableFile::Open(temp, WriteMode::kReplaceExisting);
      if (!file.ok()) return file.status();
      status = file->WriteAt(0, std::as_bytes(std::span(valid->data(), valid->size())));
      if (!status.ok()) return status;
      status = file->Flush();
      if (!status.ok()) return status;
    }
    return Rename(temp, dest, true);
  }
  absl::Status SaveState(const bep::Index& idx) override {
    bep::ProtoWriter w;bep::EncodeIndex(&w,idx);if(w.size()>8*1024*1024)return absl::ResourceExhaustedError("sync state too large");
    auto tmp=root_+u".symbian-sync-state.tmp",dest=root_+u".symbian-sync-state";
    {auto f=symbian::api::storage::WritableFile::Open(tmp,symbian::api::storage::WriteMode::kReplaceExisting);if(!f.ok())return f.status();
      for(size_t done=0;done<w.size();){auto len=std::min<size_t>(32768,w.size()-done);auto s=f->WriteAt(done,std::span<const std::byte>(reinterpret_cast<const std::byte*>(w.data().data()+done),len));if(!s.ok())return s;done+=len;}auto s=f->Flush();if(!s.ok())return s;}
    return Rename(tmp,dest,true);
  }
  absl::Status EnsureDirectory(const std::string& name) override {
    auto path = ToPath(name);
    if (!path.ok()) return path.status();
    if (path->size() >= 256) return absl::InvalidArgumentError("directory path too long");
    return symbian::api::storage::CreateDirectories(*path + u"\\");
  }
  absl::Status BeginReceive(const bep::FileInfo& f) override {
    if(incoming_)return absl::FailedPreconditionError("download already active");
    auto dest=ToPath(f.name);if(!dest.ok())return dest.status();
    auto dir=dest->substr(0,dest->find_last_of(u'\\')+1);auto s=symbian::api::storage::CreateDirectories(dir);if(!s.ok())return s;
    temp_=root_+u".symbian-sync-part";
    auto file=symbian::api::storage::WritableFile::Open(temp_,symbian::api::storage::WriteMode::kReplaceExisting);if(!file.ok()){temp_.clear();return file.status();}
    incoming_.emplace(std::move(*file));return absl::OkStatus();
  }
  absl::Status WriteReceive(std::uint64_t offset,std::string_view data) override {
    if(!incoming_)return absl::FailedPreconditionError("no active download");
    for(size_t done=0;done<data.size();){auto n=std::min<size_t>(32768,data.size()-done);auto s=incoming_->WriteAt(offset+done,std::span<const std::byte>(reinterpret_cast<const std::byte*>(data.data()+done),n));if(!s.ok())return s;done+=n;}return absl::OkStatus();
  }
  absl::Status CommitReceive(const bep::FileInfo& f,const bep::FileInfo* expected) override {
    if(!incoming_)return absl::FailedPreconditionError("no active download");
    auto s=incoming_->Flush();incoming_.reset();if(!s.ok())return s;
    auto dest=ToPath(f.name);if(!dest.ok())return dest.status();
    // Refuse to overwrite an unindexed file or a changed local file.
    bool replace=false;
    if(expected){
      auto old=symbian::api::storage::ReadOnlyFile::Open(*dest);if(!old.ok())return old.status();auto n=old->Size();if(!n.ok())return n.status();if(*n!=static_cast<std::uint64_t>(expected->size))return absl::FailedPreconditionError("local file changed during receive");
      for(auto& block:expected->blocks){if(!block.size)continue;auto bytes=ReadBlock(f.name,block.offset,block.size);if(!bytes.ok())return bytes.status();std::uint8_t digest[32];bep::Sha256Bytes(bytes->data(),bytes->size(),digest);if(block.hash!=std::string(reinterpret_cast<const char*>(digest),32))return absl::FailedPreconditionError("local file changed during receive");}
      replace=true;
    }
    s=Rename(temp_,*dest,replace);if(s.ok())temp_.clear();return s;
  }
  void AbortReceive() override {
    incoming_.reset();if(temp_.empty())return;
    RFs fs;if(fs.Connect()==KErrNone){(void)fs.Delete(Des(temp_));fs.Close();}temp_.clear();
  }
 private:
  static TPtrC Des(std::u16string_view p){return TPtrC(reinterpret_cast<const TUint16*>(p.data()),static_cast<TInt>(p.size()));}
  static absl::Status Rename(const std::u16string& src,const std::u16string& dst,bool replace){
    RFs fs;TInt e=fs.Connect();if(e==KErrNone){e=replace?fs.Replace(Des(src),Des(dst)):fs.Rename(Des(src),Des(dst));if(replace&&e==KErrNotFound)e=fs.Rename(Des(src),Des(dst));fs.Close();}
    if(e!=KErrNone)return absl::FailedPreconditionError("file rename failed: "+std::to_string(e));return absl::OkStatus();
  }
  // Convert canonical UTF-8 rather than destructively substituting '?'.
  absl::StatusOr<std::u16string> ToPath(const std::string& name) const {
    std::u16string path=root_;
    for(size_t i=0;i<name.size();){unsigned c=static_cast<unsigned char>(name[i++]);unsigned cp=c;int more=0;
      if(c>=0xC2&&c<=0xDF){cp=c&31;more=1;}else if(c>=0xE0&&c<=0xEF){cp=c&15;more=2;}else if(c>=0xF0&&c<=0xF4){cp=c&7;more=3;}else if(c>=128)return absl::InvalidArgumentError("bad UTF-8 name");
      for(int j=0;j<more;j++){if(i>=name.size())return absl::InvalidArgumentError("bad UTF-8 name");unsigned b=static_cast<unsigned char>(name[i++]);if((b&0xC0)!=0x80)return absl::InvalidArgumentError("bad UTF-8 name");cp=(cp<<6)|(b&63);}
      if((more==1&&cp<128)||(more==2&&cp<2048)||(more==3&&cp<65536)||cp>0x10FFFF||(cp>=0xD800&&cp<=0xDFFF))return absl::InvalidArgumentError("bad UTF-8 name");
      if(cp<=0xFFFF)path.push_back(cp=='/'?u'\\':static_cast<char16_t>(cp));else {cp-=0x10000;path.push_back(static_cast<char16_t>(0xD800+(cp>>10)));path.push_back(static_cast<char16_t>(0xDC00+(cp&1023)));}
    }
    if(path.size()>256)return absl::InvalidArgumentError("Symbian file path too long");return path;
  }
  static std::string FromUtf16(const std::u16string& in){
    std::string out;for(size_t i=0;i<in.size();++i){unsigned cp=in[i];if(cp>=0xD800&&cp<=0xDBFF&&i+1<in.size()&&in[i+1]>=0xDC00&&in[i+1]<=0xDFFF){cp=0x10000+((cp-0xD800)<<10)+(in[++i]-0xDC00);}else if(cp>=0xD800&&cp<=0xDFFF)return {};
      if(cp<128)out.push_back(static_cast<char>(cp));else if(cp<2048){out.push_back(static_cast<char>(0xC0|(cp>>6)));out.push_back(static_cast<char>(0x80|(cp&63)));}else if(cp<65536){out.push_back(static_cast<char>(0xE0|(cp>>12)));out.push_back(static_cast<char>(0x80|((cp>>6)&63)));out.push_back(static_cast<char>(0x80|(cp&63)));}else{out.push_back(static_cast<char>(0xF0|(cp>>18)));out.push_back(static_cast<char>(0x80|((cp>>12)&63)));out.push_back(static_cast<char>(0x80|((cp>>6)&63)));out.push_back(static_cast<char>(0x80|(cp&63)));}}
    return out;
  }
  absl::Status ScanDir(const std::u16string& dir,const std::string& prefix,std::vector<Entry>* out){
    auto reader=symbian::api::storage::DirectoryReader::Open(dir);if(!reader.ok())return reader.status();
    RFs fs;TInt connect=fs.Connect();if(connect!=KErrNone)return absl::UnavailableError("File Server connect failed");
    struct Close {RFs& fs;~Close(){fs.Close();}} close{fs};
    for(;;){auto next=reader->Next();if(!next.ok())return next.status();if(!*next)break;const auto& entry=**next;
      std::string name=FromUtf16(entry.name);if(name.empty()||name[0]=='.')continue;
      Entry e;e.name=prefix+name;e.is_directory=entry.is_directory;e.size=entry.size_bytes.value_or(0);
      auto fullname=dir+entry.name;TEntry native;
      TInt result=fs.Entry(Des(fullname),native);
      if(result!=KErrNone)return absl::UnavailableError("File Server entry: "+std::to_string(result));
      if(!e.is_directory && !entry.size_bytes) e.size=native.iSize;
      TTime epoch(TDateTime(1970,EJanuary,0,0,0,0,0));
      e.modified_s=native.iModified.MicroSecondsFrom(epoch).Int64()/1000000;
      out->push_back(e);if(entry.is_directory){auto s=ScanDir(fullname+u"\\",prefix+name+"/",out);if(!s.ok())return s;}
    }
    return absl::OkStatus();
  }
  std::u16string root_,temp_;
  std::optional<symbian::api::storage::WritableFile> incoming_;
};

// Shown in the window header so a screenshot alone proves which build is
// installed on the phone. Keep in sync with [package] version in symbian.toml.
constexpr char kBuildTag[] = "v0.5.7";
// Process-lifetime configuration/state: workers can be completing a native RPC on Exit.
direct::Config* g_direct=nullptr;
bool first_run = false;
std::string g_config_error;
std::atomic<bool> g_stop{false};

std::string ConfigDir() {
  if (first_run) return direct::kPrivateDir;
  return g_direct ? g_direct->directory : R"(C:\Data\SyncthingConfig\)";
}

// ---- UI (based on the SDK smoke-app window pattern) ------------------------------

int FooterHeight(TSize size) {
  return size.iHeight >= 480 ? 64 : 32;
}

void Text(CWindowGc* absl_nonnull gc, std::string_view text, int x, int y) {
  // This build uses ASCII text; convert to UTF-16 at the drawing API.
  TUint16 units[256];
  int length = 0;
  while (length < 256 && static_cast<std::size_t>(length) < text.size()) {
    units[length] = static_cast<unsigned char>(text[length]);
    ++length;
  }
  gc->DrawText(TPtrC16(units, length), TPoint(x, y));
}

// Measured pixel width of an ASCII substring with the given font.
TInt TextWidthPx(CFont* absl_nonnull font, std::string_view text) {
  TUint16 units[256];
  TInt length = 0;
  while (length < 256 && static_cast<std::size_t>(length) < text.size()) {
    units[length] = static_cast<unsigned char>(text[length]);
    ++length;
  }
  return font->TextWidthInPixels(TPtrC16(units, length));
}

// Greedy word-aware wrap into out, so no log line is ever clipped at the
// window edge (the N8 screen is only 640 px wide; long status lines such as
// the listen-failure hint used to run off the right edge).
void WrapText(CFont* absl_nonnull font, std::string_view text, int max_width,
              std::vector<std::string>& out) {
  std::size_t start = 0;
  while (start < text.size()) {
    // Largest prefix of text[start..] that fits max_width.
    std::size_t end = start + 1;
    while (end < text.size() &&
           TextWidthPx(font, text.substr(start, end - start + 1)) <=
               max_width) {
      ++end;
    }
    if (end < text.size()) {
      // Prefer a word boundary: back up to the last space inside the chunk.
      std::size_t space = std::string::npos;
      for (std::size_t i = end - 1; i > start; --i) {
        if (text[i - 1] == ' ') {
          space = i;
          break;
        }
      }
      if (space != std::string::npos && space > start) end = space;
    }
    out.emplace_back(text.substr(start, end - start));
    start = end;
    while (start < text.size() && text[start] == ' ') ++start;
  }
  if (out.empty()) out.emplace_back();
}

using PairPage = direct::Pairing::Page;
using PairAction = direct::Pairing::Action;

void DrawPairing(CWindowGc* absl_nonnull gc, CFont* absl_nonnull font, TSize size,
                 const direct::Pairing& pair, direct::ScanJob* scan) {
  const int w = size.iWidth, h = size.iHeight;
  const bool wide = w > h;
  const int step = h >= 480 ? 26 : 18;
  const int foot = h - (h >= 480 ? 62 : 38);
  constexpr TUint32 white = 0xffffff, accent = 0x8ad9ed;
  auto box = [&](int x, int y, int r, int b, TUint32 color) {
    gc->SetPenStyle(CGraphicsContext::ENullPen);
    gc->SetBrushStyle(CGraphicsContext::ESolidBrush);
    gc->SetBrushColor(TRgb(color));
    gc->DrawRect(TRect(x,y,r,b));
  };
  auto label = [&](std::string_view s, int x, int y, TUint32 color = 0xffffff) {
    gc->SetPenStyle(CGraphicsContext::ESolidPen);
    gc->SetPenColor(TRgb(color));
    Text(gc,s,std::max(3,x-TextWidthPx(font,s)/2),y);
  };
  auto paragraph = [&](std::string_view s, int& y, TUint32 color = 0xffffff) {
    std::vector<std::string> lines;
    WrapText(font, s, w-24, lines);
    for (auto& line : lines) {
      if (y >= foot-3) break;
      label(line, w/2, y, color);
      y += step;
    }
  };
  auto device = [&](const std::string& id, int x, int start, int spacing) {
    for (size_t i = 0; i < id.size(); i+=16)
      label(id.substr(i,16), x, start+static_cast<int>(i/16)*spacing);
  };
  box(0,0,w,h,0x1c2430);
  gc->UseFont(font);
  int y = step+6;
  int error_y = foot-step/2;
  switch (pair.page) {
    case PairPage::Creating:
      label("Creating your Device ID", w/2, h/3, accent);
      label("Keep this app open",w/2,h/3+2*step);
      break;
    case PairPage::Error:
      label("Setup stopped",w/2,y,accent);
      y += step*2;
      paragraph(pair.error,y);
      break;
    case PairPage::Identity: {
      int x = wide ? w*3/4 : w/2;
      label("My Device ID",x,wide ? h/5 : y,accent);
      const int modules = pair.qr.Size();
      const int side = wide ? std::min(w/2-12,foot-16) : std::min(w-16,foot-8*step);
      if (modules && side >= modules+8) {
        const int pitch = side/(modules+8);
        const int pixels = (modules+8)*pitch;
        const int left = (wide ? w/4 : w/2)-pixels/2;
        const int top = wide ? (foot-pixels)/2 : y+10;
        box(left,top,left+pixels,top+pixels,white);
        for (int j=0; j<modules; ++j) {
          for (int i=0; i<modules; ++i) {
            if (!pair.qr.Black(i,j)) continue;
            const int a = left+(i+4)*pitch, b = top+(j+4)*pitch;
            box(a,b,a+pitch,b+pitch,0);
          }
        }
        y = top+pixels+step+6;
      }
      device(pair.local,x,wide ? h/5+2*step : y,step);
      if (wide) error_y = foot-step;
      if (pair.error.empty()) label(pair.editable ? "One paired device" : pair.configured ? "Scan to check peer ID" :
                                    "Add this ID on the peer",x,error_y,accent);
      break;
    }
    case PairPage::Camera: {
      label(pair.configured && !pair.editable ? "Check paired device" : "Scan peer Device ID",w/2,y,accent);
      y += step;
      label("Show ID on the other device",w/2,y);
      if (!scan) break;
      std::lock_guard<std::mutex> guard(scan->lock);
      const int width = scan->width, height = scan->height;
      if (scan->preview.empty()) {
        label("Opening camera...",w/2,h/2);
        break;
      }
      CFbsBitmap preview;
      if (preview.Create(TSize(width,height),EGray256) == KErrNone) {
        TBuf8<804> row;
        for (int i=0; i<height; ++i) {
          row.Copy(TPtrC8(scan->preview.data()+i*width,width));
          while (row.Length()%4) row.Append(0);
          preview.SetScanLine(row,i);
        }
        int dw = std::min(w-12, width*(foot-y-step-16)/height);
        int dh = dw*height/width;
        int top = y+8+(foot-y-step-16-dh)/2;
        gc->DrawBitmap(TRect((w-dw)/2,top,(w+dw)/2,top+dh), &preview);
      }
      label("Center the QR code",w/2,error_y,accent);
      break;
    }
    case PairPage::Peer:
      label("1/3   Other Device ID",w/2,step+1,accent);
      device(pair.fields.peer,w/2,h*14/100,h*5/100);
      error_y = h*37/100;
      if (pair.error.empty()) label("Scan QR or type 8 groups",w/2,error_y,accent);
      break;
    case PairPage::Address:
      label("2/3   Peer LAN address",w/2,step+1,accent);
      label(pair.fields.host + ":" + pair.fields.port,w/2,h*32/100);
      error_y = h*39/100;
      break;
    case PairPage::Folder: {
      label("3/3   Shared folder ID",w/2,step+1,accent);
      std::string shown = pair.fields.folder;
      while (!shown.empty() && TextWidthPx(font,shown)>w-32) shown.erase(0,1);
      label(shown,w/2,h/5);
      error_y = h*35/100;
      if (pair.error.empty()) label("Use the exact folder ID",w/2,error_y,accent);
      break;
    }
    case PairPage::Review: {
      label("Confirm the other device",w/2,y,accent);
      y += step+4;
      device(pair.fields.peer,w/2,y,step);
      y += step*4+6;
      paragraph(pair.fields.host+":"+pair.fields.port, y, accent);
      paragraph("Folder ID " + pair.fields.folder, y);
      paragraph("Local " + g_share_path, y);
      if (pair.error.empty()) {
        y += step/2;
        paragraph("Check all eight ID groups. On reopening, files here can be sent to this peer.", y, accent);
      }
      break;
    }
    default: break;
  }
  if (!pair.error.empty() && pair.page != PairPage::Error)
    label(pair.error,wide && pair.page==PairPage::Identity ? w*3/4 : w/2,error_y,0xffbe81);
  pair.Buttons(w,h,[&](int l,int t,int r,int b,std::string_view s,bool active){
    box(l+1,t+1,r-1,b-1,active ? 0x026b76 : 0x36465b);
    label(s,(l+r)/2,(t+b)/2+step/3);
  });
  gc->DiscardFont();
}

void DrawSettings(CWindowGc* absl_nonnull gc, CFont* absl_nonnull font,
                  TSize size, const direct::FolderEditor& editor) {
  const int w = size.iWidth, h = size.iHeight;
  const int step = h >= 480 ? 26 : 18;
  gc->SetPenStyle(CGraphicsContext::ENullPen);
  gc->SetBrushStyle(CGraphicsContext::ESolidBrush);
  gc->SetBrushColor(TRgb(0x001c2430));
  gc->DrawRect(TRect(0, 0, w, h));
  gc->UseFont(font);
  gc->SetPenStyle(CGraphicsContext::ESolidPen);
  gc->SetPenColor(TRgb(0x00ffffff));
  auto center = [&](std::string_view label, int y) {
    Text(gc, label, std::max(2, (w-TextWidthPx(font, label))/2), y);
  };
  auto paragraph = [&](std::string_view text, int& y, int end) {
    std::vector<std::string> lines;
    WrapText(font, text, w-28, lines);
    for (const auto& line : lines) {
      if (y > end) break;
      Text(gc, line, 14, y);
      y += step;
    }
  };
  if (editor.page == direct::FolderEditor::Page::kEdit) {
    center("Settings - sync folder", h/16 + 4);
    std::string shown = editor.path;
    while (shown.size()>4 && TextWidthPx(font,shown)>w-32) shown.erase(3,1);
    if (shown != editor.path) shown.insert(3,"...");
    center(shown, h*27/100);
    gc->SetPenColor(TRgb(editor.error.empty() ? 0x008ad9ed : 0x00ffbe81));
    center(editor.error.empty() ? "Choose drive and path" : editor.error, h*34/100);
  } else {
    center("Use this sync folder?", h/12);
    int y = h/12 + step + 6;
    gc->SetPenColor(TRgb(0x008ad9ed));
    paragraph(editor.path, y, h/2);
    y += step/2;
    gc->SetPenColor(TRgb(0x00ffffff));
    paragraph("Files here will sync with the PC. Existing files in the old folder stay there. Reopen the app after saving.", y, h-FooterHeight(size)-10);
    if (!editor.error.empty()) {
      gc->SetPenColor(TRgb(0x00ffbe81));
      y += 6;
      paragraph(editor.error, y, h-FooterHeight(size)-6);
    }
  }
  editor.Buttons(w, h, [&](int l, int t, int r, int b, std::string_view label, bool active) {
    gc->SetPenStyle(CGraphicsContext::ENullPen);
    gc->SetBrushColor(TRgb(active ? 0x00026b76 : 0x0036465b));
    gc->DrawRect(TRect(l+1,t+1,r-1,b-1));
    gc->SetPenStyle(CGraphicsContext::ESolidPen);
    gc->SetPenColor(TRgb(0x00ffffff));
    Text(gc, label, l+std::max(1,(r-l-TextWidthPx(font,label))/2), (t+b)/2+step/3);
  });
  gc->DiscardFont();
}

void Draw(CWindowGc* absl_nonnull gc, CFont* absl_nonnull font, TSize size,
          const std::vector<std::string>& lines, const std::string& device_id,
          absl::Time last_progress) {
  gc->SetPenStyle(CGraphicsContext::ENullPen);
  gc->SetBrushStyle(CGraphicsContext::ESolidBrush);
  gc->SetBrushColor(TRgb(0x001c2430));
  gc->DrawRect(TRect(0, 0, size.iWidth, size.iHeight));
  gc->UseFont(font);
  gc->SetPenColor(TRgb(0x00ffffff));
  gc->SetPenStyle(CGraphicsContext::ESolidPen);
  const bool compact = size.iHeight < 480;
  const int footer = FooterHeight(size);
  const int id_step = compact ? 20 : 26;

  // Split the 63-character hyphenated device ID into short lines at hyphen
  // boundaries so nothing is clipped on narrow screens (the old single-line
  // rendering overflowed the right edge of the N8 display).
  std::vector<std::string> id_lines;
  {
    std::string line;
    for (char c : device_id) {
      line.push_back(c);
      if (c == '-' && line.size() >= 14) {
        id_lines.push_back(line);
        line.clear();
      }
    }
    if (!line.empty()) id_lines.push_back(line);
  }

  // Header: title + device ID label + wrapped ID lines + folder + status +
  // server IP, then a scrolling log area. Header height depends on the ID
  // line count.
  const int header = (compact ? 52 : 82) +
                     static_cast<int>(id_lines.size()) * id_step +
                     (compact ? 64 : 82);
  const int first_line = header + 8;
  const int available = size.iHeight - footer - first_line;
  const int spacing = available / 8 < 24 ? available / 8 : 24;
  const int line_height = spacing < 11 ? 11 : spacing;
  const int capacity = std::max(0, available / line_height + 1);
  // Wrap log lines at the measured window width (16 px margin each side) so
  // nothing is ever clipped at the right edge of the screen.
  std::vector<std::string> wrapped;
  wrapped.reserve(lines.size() * 2);
  for (const std::string& line : lines) {
    WrapText(font, line, size.iWidth - 32, wrapped);
  }
  const int count = static_cast<int>(wrapped.size());
  const int start = count > capacity ? count - capacity : 0;

  Text(gc, std::string("Syncthing Client  ") + kBuildTag, 16,
       compact ? 14 : 24);
  Text(gc, "Device ID (tap for QR)", 16, compact ? 34 : 54);
  int y = compact ? 52 : 82;
  for (const std::string& id_line : id_lines) {
    Text(gc, id_line, 16, y);
    y += id_step;
  }
  Text(gc, std::string("Folder: ") + (g_direct ? g_direct->folder : "(not configured)"), 16, y);
  y += id_step;
  const auto phase = g_connection_state.load();
  std::string status;
  if (!g_config_error.empty()) {
    status = "CONFIG ERROR - see log";
  } else if (!g_share_error.empty()) {
    status = "Check folder in Settings";
  } else if (g_direct) {
    // Keep the last stage visible if a native call stops making progress.
    const auto elapsed = absl::ToInt64Seconds(absl::Now() - last_progress);
    switch (phase) {
      case Phase::kCrypto:
        status = elapsed >= 15 ? "Crypto stalled" : "Starting crypto";
        break;
      case Phase::kStartupFailed: status = "Startup failed - see log"; break;
      case Phase::kWlan: status = "Starting WLAN"; break;
      case Phase::kConnecting: status = "TCP/TLS connecting"; break;
      case Phase::kRetrying: status = "Sync stopped - retrying"; break;
      case Phase::kSyncing: status = "TLS OK - preparing sync"; break;
      case Phase::kConnected: status = "Connected - index sent"; break;
    }
    if (phase == Phase::kCrypto || phase == Phase::kConnecting || phase == Phase::kSyncing) {
      if (elapsed >= 1) status += " " + std::to_string(elapsed) + "s";
    }
  }
  Text(gc, status, 16, y);
  y += id_step;
  std::string detail = g_direct ? "Server: " + g_direct->host + ":" + std::to_string(g_direct->port)
                                : "WLAN: not started";
  if (phase == Phase::kConnected || phase == Phase::kStartupFailed) {
    detail = "Local: " + g_share_path;
    if (TextWidthPx(font,detail) > size.iWidth-32) {
      while (detail.size()>1 && TextWidthPx(font,detail+"...")>size.iWidth-32) detail.pop_back();
      detail += "...";
    }
  }
  Text(gc, detail, 16, y);
  for (int i = start; i < count; ++i) {
    Text(gc, wrapped[static_cast<std::size_t>(i)], 16,
         first_line + (i - start) * line_height);
  }
  gc->SetBrushColor(TRgb(0x00406080));
  gc->DrawRect(TRect(0, size.iHeight - footer, size.iWidth, size.iHeight));
  Text(gc, "Clear", 20, size.iHeight - (compact ? 10 : 24));
  Text(gc, "Settings", (size.iWidth - TextWidthPx(font, "Settings"))/2, size.iHeight - (compact ? 10 : 24));
  Text(gc, "Exit", size.iWidth - 76, size.iHeight - (compact ? 10 : 24));
  gc->DiscardFont();
}

TInt RunWindow(RWsSession* absl_nonnull session,
               CWsScreenDevice* absl_nonnull screen,
               CWindowGc* absl_nonnull gc, StatusQueue* queue,
               const std::uint8_t digest[32]) {
  const TSize size = screen->SizeInPixels();
  if (size.iWidth < 176 || size.iHeight < 208) {
    return KErrNotSupported;
  }
  CFont* absl_nullable font = nullptr;
  _LIT(KTypeface, "");
  const TFontSpec specification(KTypeface, size.iHeight >= 480 ? 160 : 110);
  TInt result =
      screen->GetNearestFontToDesignHeightInTwips(font, specification);
  if (result != KErrNone) {
    return result;
  }
  RWindowGroup group(*session);
  result = group.Construct(1, ETrue);
  if (result != KErrNone) {
    screen->ReleaseFont(font);
    return result;
  }
  RWindow window(*session);
  result = window.Construct(group, 2);
  if (result != KErrNone) {
    group.Close();
    screen->ReleaseFont(font);
    return result;
  }

  std::string device_id = g_config_error.empty()?bep::DeviceIdString(digest):"Not configured";
  std::vector<std::string> lines;
  direct::FolderEditor editor;
  direct::Pairing pair;
  struct Job {
    std::string id, error;
    std::atomic<bool> done{false};
  };
  auto setup = std::make_shared<Job>();
  std::shared_ptr<direct::ScanJob> scan;
  std::unique_ptr<symbian::concurrency::WorkerExecutor> camera;
  bool fbs = false;
  // The worker can still be completing a native RPC on exit.
  auto* worker = new symbian::concurrency::WorkerExecutor();
  if (first_run) {
    pair.page = PairPage::Creating;
    (void)worker->PostFiber([queue, setup]() {
      QueueSink sink(queue);
      auto result = direct::PreparePhone(sink);
      if (result.ok()) setup->id = *result;
      else setup->error = std::string(result.status().message());
      setup->done = true;
    }, 256 * 1024);
  } else if (!g_config_error.empty()) {
    queue->Push(g_config_error);
  } else if (!g_share_error.empty()) {
    queue->Push(g_share_error);
  } else if (g_direct) {
    queue->Push("Config: " + g_direct->directory);
    queue->Push("Direct WLAN mode (no broadcast needed)");
    (void)worker->PostFiber([queue]() {
      QueueSink sink(queue);
      auto root = direct::WidePath(g_share_path);
      sink.OnLine("Local: " + g_share_path);
      auto ready = direct::EnsureShare(root);
      if (!ready.ok()) {
        g_connection_state.store(Phase::kStartupFailed);
        sink.OnLine("Folder unavailable. Open Settings.");
        sink.OnLine(ready.message());
        return;
      }
      SymbianFolderSource source(std::move(root));
      direct::Run(*g_direct, source, sink, g_stop, g_connection_state);
    }, 256 * 1024);
  }

  symbian::concurrency::EventExecutor executor;
  absl::Status dispatch_status;
  int due = 0;
  unsigned int generation = 0;
  const absl::Status opened = executor.Open();
  if (!opened.ok()) {
    g_stop.store(true);
    worker->Close();
    window.Close();
    group.Close();
    screen->ReleaseFont(font);
    return symbian::NativeErrorFromStatus(opened);
  }
  auto cancel_tasks = [&] {
    ++generation;
    due = 0;
  };
  auto schedule_poll = [&] {
    auto task = executor.ScheduleAfter(absl::Milliseconds(scan ? 150 : 1000));
    task.OnReady([&, scheduled_generation = generation](const auto& completion) {
      if (completion.ok()) {
        const absl::Status queued = executor.DispatchToEvent([&,
                                                              scheduled_generation] {
          if (scheduled_generation == generation) {
            ++due;
          }
        });
        if (!queued.ok()) {
          dispatch_status = queued;
        }
      } else if (completion.status().code() != absl::StatusCode::kCancelled) {
        dispatch_status = completion.status();
      }
    });
  };
  schedule_poll();

  bool running = true;
  bool focused = true;
  auto apply = [&](PairAction action) {
    if (scan && pair.page != PairPage::Camera) {
      scan->cancel = true;
      scan.reset();
    }
    if (action == PairAction::Exit) running = false;
    if (action == PairAction::Save) {
      auto saved = direct::SavePairing(pair.fields, pair.local, pair.editable);
      if (saved.ok()) running = false;
      else pair.error = std::string(saved.message());
    }
    if (action == PairAction::Scan) {
      if (!fbs) fbs = RFbsSession::Connect() == KErrNone;
      if (!fbs) {
        pair.Scanned({}, KErrNotReady);
        return;
      }
      if (!camera) camera = std::make_unique<symbian::concurrency::WorkerExecutor>();
      scan = std::make_shared<direct::ScanJob>();
      (void)camera->PostFiber([job=scan]() { direct::ScanDevice(*job); }, 256 * 1024);
      cancel_tasks();
      schedule_poll();
    }
  };
  auto last_progress = absl::Now();
  group.SetOrdinalPosition(0);
  window.SetExtent(TPoint(0, 0), size);
  window.SetVisible(ETrue);
  window.Activate();
  TRequestStatus events;
  TRequestStatus redraws;
  session->EventReady(&events);
  session->RedrawReady(&redraws);
  window.Invalidate();
  session->Flush();

  while (running) {
    const absl::Status dispatched = executor.DispatchReady();
    if (!dispatched.ok() || !dispatch_status.ok()) {
      result = symbian::NativeErrorFromStatus(dispatched.ok() ? dispatch_status
                                                              : dispatched);
      break;
    }
    const int polls = std::exchange(due, 0);
    for (int i = 0; i < polls; ++i) {
      if (pair.page == PairPage::Creating && setup->done.load()) {
        if (setup->id.empty()) {
          pair.page = PairPage::Error;
          pair.error = setup->error;
        } else {
          device_id = setup->id;
          pair.Show(device_id);
        }
      }
      if (scan && scan->done.load()) {
        pair.Scanned(scan->device, scan->error);
        scan.reset();
      }
      std::vector<std::string> fresh = queue->Drain();
      if (!fresh.empty()) {
        last_progress = absl::Now();
        for (auto& line : fresh) {
          if (lines.size() >= static_cast<std::size_t>(kMaxStatusLines)) {
            lines.erase(lines.begin());
          }
          lines.push_back(std::move(line));
        }
        window.Invalidate();
      }
    }
    if (polls > 0) {
      // Schedule the next poll even when no new log lines were received.
      window.Invalidate();
      schedule_poll();
    }
    if (events == KRequestPending && redraws == KRequestPending && polls == 0) {
      executor.Park();
    }
    if (events != KRequestPending) {
      if (events.Int() != KErrNone) {
        result = events.Int();
        break;
      }
      TWsEvent event;
      session->GetEvent(event);
      switch (event.Type()) {
        case EEventFocusLost:
          focused = false;
          if (scan) apply(pair.Back());
          window.Invalidate();
          break;
        case EEventFocusGained:
          focused = true;
          window.Invalidate();
          break;
        case EEventWindowClose:
          running = false;
          break;
        case EEventKey:
          if (pair.page != PairPage::Closed) {
            if (event.Key()->iCode == EKeyEscape || event.Key()->iCode == EKeyDevice1) {
              apply(pair.Back());
              window.Invalidate();
            }
            break;
          }
          if (editor.page != direct::FolderEditor::Page::kClosed) {
            if (event.Key()->iCode == EKeyEscape || event.Key()->iCode == EKeyDevice1) {
              editor.Back();
              window.Invalidate();
            }
            break;
          }
          if (event.Key()->iCode == EKeyEscape ||
              event.Key()->iCode == EKeyDevice1) {
            running = false;
          } else if (event.Key()->iCode == EKeyBackspace ||
                     event.Key()->iCode == EKeyDevice0) {
            cancel_tasks();
            lines.clear();
            window.Invalidate();
            schedule_poll();
          } else if (focused && (event.Key()->iCode == EKeyEnter ||
                                 event.Key()->iCode == EKeyDevice3)) {
            window.Invalidate();
          }
          break;
        case EEventPointer:
          if (focused && event.Handle() == 2 &&
              event.Pointer()->iType == TPointerEvent::EButton1Down) {
            const TPoint position = event.Pointer()->iPosition;
            if (pair.page != PairPage::Closed) {
              apply(pair.Tap(position.iX,position.iY,size.iWidth,size.iHeight));
              window.Invalidate();
            } else if (editor.page != direct::FolderEditor::Page::kClosed) {
              if (editor.Tap(position.iX, position.iY, size.iWidth, size.iHeight)) {
                auto saved = SymbianFolderSource::SavePath(ConfigDir(), editor.path);
                if (saved.ok()) running = false;
                else editor.error = "Save failed: " + std::string(saved.message());
              }
              window.Invalidate();
            } else if (g_direct && position.iY < (size.iHeight >= 480 ? 174 : 124)) {
              auto peer = bep::DeviceIdString(
                  reinterpret_cast<const std::uint8_t*>(g_direct->peer_id.data()));
              direct::PairSettings saved{g_direct->host, std::to_string(g_direct->port),
                                          g_direct->folder, peer};
              pair.Show(device_id, peer, g_direct->directory == direct::kPrivateDir ? &saved : nullptr);
              window.Invalidate();
            } else if (position.iY >= size.iHeight - FooterHeight(size)) {
              if (position.iX >= 2*size.iWidth / 3) {
                running = false;
              } else if (position.iX >= size.iWidth / 3) {
                editor.Open(g_share_path);
                window.Invalidate();
              } else {
                cancel_tasks();
                lines.clear();
                window.Invalidate();
                schedule_poll();
              }
            }
          }
          break;
        default:
          break;
      }
      if (running) {
        session->EventReady(&events);
      }
    }
    if (redraws != KRequestPending) {
      if (redraws.Int() != KErrNone) {
        result = redraws.Int();
        break;
      }
      TWsRedrawEvent redraw;
      session->GetRedraw(redraw);
      if (redraw.Handle() == 2) {
        window.BeginRedraw(redraw.Rect());
        gc->Activate(window);
        if (pair.page != PairPage::Closed)
          DrawPairing(gc, font, size, pair, scan.get());
        else if (editor.page == direct::FolderEditor::Page::kClosed)
          Draw(gc, font, size, lines, device_id, last_progress);
        else
          DrawSettings(gc, font, size, editor);
        gc->Deactivate();
        window.EndRedraw();
      }
      if (running) {
        session->RedrawReady(&redraws);
      }
    }
    session->Flush();
  }

  session->EventReadyCancel();
  session->RedrawReadyCancel();
  if (events == KRequestPending) {
    User::WaitForRequest(events);
  }
  if (redraws == KRequestPending) {
    User::WaitForRequest(redraws);
  }
  cancel_tasks();
  executor.Close();
  g_stop.store(true);
  if (scan) scan->cancel = true;
  if (camera) camera->Close();
  if (fbs) RFbsSession::Disconnect();
  worker->Close();  // no blocking join; process exit closes native requests
  window.Close();
  group.Close();
  session->Flush();
  screen->ReleaseFont(font);
  return result;
}

}  // namespace

int main() {
  static std::uint8_t digest[32];
  auto config=direct::LoadConfig(&first_run);
  if (config.ok()) {
    g_direct=new direct::Config(std::move(*config));
    std::memcpy(digest,g_direct->local_id.data(),32);
  } else if (!first_run) {
    g_config_error = "Configuration: " + std::string(config.status().message());
  }

  auto path = direct::LoadSharePath(ConfigDir());
  if (path.ok()) g_share_path = *path;
  else g_share_error = "Sync folder: " + std::string(path.status().message());

  RWsSession session;
  TInt result = session.Connect();
  if (result != KErrNone) {
    return result;
  }
  {
    CWsScreenDevice screen(session);
    result = screen.Construct();
    if (result == KErrNone) {
      CWindowGc gc(&screen);
      result = gc.Construct();
      if (result == KErrNone) {
        static StatusQueue queue;
        result = RunWindow(&session, &screen, &gc, &queue, digest);
      }
    }
  }
  session.Close();
  return result;
}

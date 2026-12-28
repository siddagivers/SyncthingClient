#include "camera_scan.h"

#include <algorithm>
#include <memory>

#include <e32base.h>
#include <ECam.h>
#include <fbs.h>

#include "device_qr.h"

namespace direct {
namespace {

class Viewfinder final : public MCameraObserver {
 public:
  explicit Viewfinder(ScanJob& job) : job_(job) {}
  ~Viewfinder() {
    delete timer_;
    if (streaming_) camera_->StopViewFinder();
    if (powered_) camera_->PowerOff();
    if (reserved_) camera_->Release();
    delete camera_;
  }

  void RunL() {
    if (job_.cancel) return;
    if (CCamera::CamerasAvailable() < 1) User::Leave(KErrNotFound);
    camera_ = CCamera::NewL(*this, 0);
    timer_ = CPeriodic::NewL(CActive::EPriorityHigh);
    timer_->Start(100000, 100000, TCallBack(Tick, this));
    camera_->Reserve();
    CActiveScheduler::Start();
  }

 private:
  static TInt Tick(TAny* context) {
    auto* self = static_cast<Viewfinder*>(context);
    if (self->job_.cancel) self->Finish(KErrCancel);
    else if (++self->ticks_ >= 350) self->Finish(KErrTimedOut);
    else self->ready_ = true;
    return 1;
  }
  void Finish(TInt error) {
    job_.error = error;
    CActiveScheduler::Stop();
  }
  void ReserveComplete(TInt error) override {
    if (error) return Finish(error);
    reserved_ = true;
    camera_->PowerOn();
  }
  void PowerOnComplete(TInt error) override {
    if (error) return Finish(error);
    powered_ = true;
    TSize size(320, 240);
    TRAP(error, camera_->StartViewFinderBitmapsL(size));
    if (error) return Finish(error);
    streaming_ = true;
  }
  void ViewFinderFrameReady(CFbsBitmap& bitmap) override {
    if (!ready_ || job_.cancel) return;
    ready_ = false;
    const auto size = bitmap.SizeInPixels();
    const int w = size.iWidth, h = size.iHeight;
    auto* image = scanner_.Begin(w, h);
    if (!image) return Finish(KErrNotSupported);
    TBuf8<804> row;
    for (int y = 0; y < h; ++y) {
      bitmap.GetScanLine(row, TPoint(0, y), w, EGray256);
      if (row.Length() < w) return Finish(KErrCorrupt);
      std::copy_n(row.Ptr(), w, image + y * w);
    }
    {
      std::lock_guard<std::mutex> guard(job_.lock);
      job_.width = w;
      job_.height = h;
      job_.preview.assign(image, image + w * h);
    }
    auto id = scanner_.Read();
    if (!id.empty()) {
      job_.device = std::move(id);
      Finish(KErrNone);
    }
  }
  void ImageReady(CFbsBitmap*, HBufC8*, TInt) override {}
  void FrameBufferReady(MFrameBuffer*, TInt) override {}

  ScanJob& job_;
  DeviceScanner scanner_;
  CCamera* camera_ = nullptr;
  CPeriodic* timer_ = nullptr;
  bool reserved_ = false, powered_ = false, streaming_ = false, ready_ = true;
  int ticks_ = 0;
};

TInt RunCamera(ScanJob& job) {
  std::unique_ptr<CTrapCleanup> cleanup(CTrapCleanup::New());
  if (!cleanup) return KErrNoMemory;
  const auto error = RFbsSession::Connect();
  if (error) return error;
  CActiveScheduler scheduler;
  CActiveScheduler::Install(&scheduler);
  TInt result;
  {
    Viewfinder view(job);
    TRAP(result, view.RunL());
  }
  CActiveScheduler::Install(nullptr);
  RFbsSession::Disconnect();
  return result ? result : job.error;
}

}  // namespace

void ScanDevice(ScanJob& job) {
  job.error = RunCamera(job);
  job.done = true;
}
}  // namespace direct

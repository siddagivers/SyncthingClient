#include "pairing.h"
#include <cassert>
#include <iostream>

using direct::Pairing;

static std::string ReadQR(const direct::DeviceQR& code, int rotate) {
  direct::DeviceScanner scanner;
  const int width = 320, height = 240, pitch = 5;
  auto* frame = scanner.Begin(width,height);
  assert(frame);
  std::fill_n(frame, width*height, 255);
  const int n = code.Size();
  for (int j=0; j<n*pitch; ++j) {
    for (int i=0; i<n*pitch; ++i) {
      int x=i/pitch,y=j/pitch;
      for (int r=0; r<rotate; ++r) {
        int old = x;
        x = n-1-y;
        y = old;
      }
      frame[(24+j)*width+i+64] = code.Black(x,y) ? 0 : 255;
    }
  }
  return scanner.Read();
}

static void Setup(int w,int h) {
  auto local = bep::DeviceIdFromDer(std::string("phone"));
  auto remote = bep::DeviceIdFromDer(std::string("desktop"));
  Pairing p;
  p.Show(local);
  assert(p.qr.Size() > 0);
  for (int r=0; r<4; ++r) assert(ReadQR(p.qr,r) == local);
  auto tap = [&](std::string_view key) {
    int x=-1,y=-1;
    p.Buttons(w,h,[&](int l,int t,int r,int b,std::string_view label,bool){
      assert(l>=0 && t>=0 && r<=w && b<=h && l<r && t<b);
      if (label==key) { x=(l+r)/2; y=(t+b)/2; }
    });
    assert(x>=0);
    return p.Tap(x,y,w,h);
  };
  using Page = Pairing::Page;
  using Action = Pairing::Action;
  tap("Pair device");
  assert(tap("Scan QR")==Action::Scan);
  p.Scanned(local,0);
  assert(!p.error.empty() && p.fields.peer.empty());
  tap("Scan QR");
  p.Scanned("https://example.org/",0);
  assert(!p.error.empty() && p.fields.peer.empty());
  tap("Scan QR");
  p.Scanned(remote,0);
  assert(p.fields.peer==remote && p.page==Page::Peer);
  tap("Clear");
  for (char c : remote) if (c!='-') tap(std::string(1,c));
  assert(p.fields.peer==remote);
  tap("Del");
  tap("Next");
  assert(p.page==Page::Peer && !p.error.empty());
  tap(remote.substr(62));
  tap("Next");
  assert(p.page==Page::Address);
  for (char c : std::string("192.0.2.1")) tap(std::string(1,c));
  tap("Port");
  tap("Clear");
  tap("0");
  tap("Next");
  assert(!p.error.empty());
  tap("Clear");
  for (char c : std::string("22000")) tap(std::string(1,c));
  tap("Next");
  assert(p.page==Page::Folder);
  for (char c : std::string("phone-123")) tap(std::string(1,c));
  tap("Next");
  assert(p.page==Page::Review);
  assert(tap("Save & exit")==Action::Save);
  assert(p.fields.Encode(local).value()=="server=192.0.2.1\nport=22000\niap=0\nfolder=phone-123\npeer_id="+remote+"\n");
  assert(!p.fields.Encode(remote).ok());
  p.fields.folder += "\nserver=x";
  assert(!p.fields.Encode(local).ok());
  p.Show(local,remote);
  assert(tap("Check peer")==Action::Scan);
  p.Scanned(bep::DeviceIdFromDer(std::string("wrong peer")),0);
  assert(p.fields.peer==remote && p.page==Page::Identity && p.error=="Different device");
  tap("Check peer");
  p.Scanned(remote,0);
  assert(p.error=="Paired device matches");
  tap("Done");
  assert(p.page==Page::Closed);
  direct::PairSettings saved{"192.0.2.1","22000","phone-123",remote};
  p.Show(local,remote,&saved);
  tap("Edit setup");
  tap("Scan QR");
  p.Scanned(remote,0);
  assert(p.page==Page::Peer);
  tap("Next");
  tap("Del");
  tap("2");
  tap("Next");
  tap("Next");
  assert(tap("Save & exit")==Action::Save);
  assert(p.fields.host=="192.0.2.2" && p.local==local && p.fields.peer==remote);
}

int main() {
  Setup(360,640);
  Setup(640,360);
  std::cout << "ON-PHONE PAIRING AND QR TESTS PASSED\n";
}

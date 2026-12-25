// Scripted BEP regression tests; no network or private certificates required.
#include "proto/session.h"
#include "proto/sha256.h"
#include <cassert>
#include <cstring>
#include <iostream>
#include <map>
#include <set>
using namespace bep;
class MemoryStream:public ByteStream {
public:
  std::vector<std::uint8_t> in,out;size_t pos=0;
  absl::StatusOr<size_t> Read(std::span<std::uint8_t> dest,absl::Time)override{
    auto n=std::min(dest.size(),in.size()-pos);n=std::min<size_t>(n,7);if(!n)return size_t{0};std::memcpy(dest.data(),in.data()+pos,n);pos+=n;return n;
  }
  absl::Status Write(std::span<const std::uint8_t> data,absl::Time)override{out.insert(out.end(),data.begin(),data.end());return absl::OkStatus();}
};
class Folder:public FolderSource {
public:
  std::set<std::string> dirs;
  absl::Status EnsureDirectory(const std::string& name) override {
    dirs.insert(name);
    return absl::OkStatus();
  }
  std::map<std::string,std::string> files;Index saved;std::string temp;bool active=false;
  absl::Status Scan(std::vector<Entry>* out)override{for(auto& [name,data]:files)out->push_back({name,static_cast<int64_t>(data.size()),100,false});return absl::OkStatus();}
  absl::StatusOr<std::vector<std::uint8_t>> ReadBlock(const std::string& name,std::uint64_t off,std::uint32_t size)override{
    auto it=files.find(name);if(it==files.end())return absl::NotFoundError("missing");if(off>it->second.size()||size>it->second.size()-off)return absl::DataLossError("range");return std::vector<std::uint8_t>(it->second.begin()+off,it->second.begin()+off+size);
  }
  bool CanReceive()const override{return true;}
  absl::Status LoadState(Index* out)override{*out=saved;return absl::OkStatus();}
  absl::Status SaveState(const Index& state)override{saved=state;return absl::OkStatus();}
  absl::Status BeginReceive(const FileInfo&)override{temp.clear();active=true;return absl::OkStatus();}
  absl::Status WriteReceive(uint64_t off,std::string_view data)override{if(!active||off!=temp.size())return absl::DataLossError("bad write");temp+=data;return absl::OkStatus();}
  absl::Status CommitReceive(const FileInfo& f,const FileInfo* expected)override{if(files.count(f.name)&&!expected)return absl::AlreadyExistsError("file exists");files[f.name]=temp;AbortReceive();return absl::OkStatus();}
  void AbortReceive()override{active=false;temp.clear();}
};
class Sink:public StatusSink{public:int ready=0;void OnIndexSent()override{++ready;}void OnLine(std::string_view line)override{std::cout<<line<<'\n';}};
static void Frame(MemoryStream& script,int type,const ProtoWriter& w){assert(SendMessage(script,type,w.data(),absl::InfiniteFuture()).ok());}
static FileInfo Remote(std::string name,std::string data,uint64_t version){FileInfo f;f.name=std::move(name);f.size=data.size();f.block_size=128*1024;f.version.counters.push_back({2,version});f.modified_s=100+version;
  if(!data.empty()){BlockInfo b;b.offset=0;b.size=data.size();uint8_t digest[32];Sha256String(data,digest);b.hash.assign(reinterpret_cast<const char*>(digest),32);f.blocks.push_back(b);}return f;}
static SessionConfig Config(){SessionConfig c;c.folder_id="test";c.local_device_id=std::string(32,'a');c.peer_device_id=std::string(32,'b');c.version_counter_id=1;return c;}
static void Script(MemoryStream& s,std::vector<FileInfo> peer,std::optional<std::string> response){Hello hello;hello.device_name="Test";assert(SendHello(s,hello,absl::InfiniteFuture()).ok());ClusterConfig cc;ClusterConfigFolder cf;cf.id="test";cf.device_ids={Config().local_device_id,Config().peer_device_id};cc.folders.push_back(cf);ProtoWriter cw0;EncodeClusterConfig(&cw0,cc);Frame(s,kMsgClusterConfig,cw0);Index idx;idx.folder="test";idx.files=std::move(peer);ProtoWriter w;EncodeIndex(&w,idx);Frame(s,kMsgIndex,w);if(response){Response r;r.id=1;r.data=*response;ProtoWriter w;EncodeResponse(&w,r);Frame(s,kMsgResponse,w);}ProtoWriter ping;Frame(s,kMsgPing,ping);CloseMessage close;close.reason="done";ProtoWriter cw;EncodeClose(&cw,close);Frame(s,kMsgClose,cw);s.in=std::move(s.out);s.out.clear();}

static void Start(MemoryStream& io, std::vector<FileInfo> peer, bool paused=false) {
  Hello h;
  h.device_name="PC";
  assert(SendHello(io,h,absl::InfiniteFuture()).ok());
  ProtoWriter cf,cc;
  cf.BytesField(1,"test");
  cf.VarintField(7,paused);
  for (auto id : {Config().local_device_id,Config().peer_device_id}) {
    ProtoWriter dev;
    dev.BytesField(1,id);
    cf.BytesField(16,std::string(dev.data().begin(),dev.data().end()));
  }
  cc.BytesField(1,std::string(cf.data().begin(),cf.data().end()));
  Frame(io,kMsgClusterConfig,cc);
  Index idx;
  idx.folder="test";
  idx.files=std::move(peer);
  ProtoWriter w;
  EncodeIndex(&w,idx);
  Frame(io,kMsgIndex,w);
}

static void Reply(MemoryStream& io, int id, const std::string& data) {
  Response r;
  r.id=id;
  r.data=data;
  ProtoWriter w;
  EncodeResponse(&w,r);
  Frame(io,kMsgResponse,w);
}

static void Update(MemoryStream& io, const FileInfo& f) {
  IndexUpdate idx;
  idx.folder="test";
  idx.files.push_back(f);
  ProtoWriter w;
  EncodeIndexUpdate(&w,idx);
  Frame(io,kMsgIndexUpdate,w);
}

static void Finish(MemoryStream& io) {
  Frame(io,kMsgClose,ProtoWriter{});
  io.in=std::move(io.out);
  io.out.clear();
}

static void TransferTests() {
  Folder folder;
  Sink sink;
  auto file=Remote("photo.jpg","old",1);
  MemoryStream paused;
  Start(paused,{file},true);
  Finish(paused);
  Session a(paused,sink,folder,Config());
  assert(!a.Run().ok() && sink.ready==0 && !folder.active);

  MemoryStream withdrawn;
  Start(withdrawn,{file});
  auto deletion=file;
  deletion.deleted=true;
  deletion.blocks.clear();
  Update(withdrawn,deletion);
  Reply(withdrawn,1,"old");
  Finish(withdrawn);
  Session b(withdrawn,sink,folder,Config());
  assert(b.Run().ok() && sink.ready==1 && !folder.active && folder.files.empty());

  MemoryStream newer;
  Start(newer,{file});
  Update(newer,Remote("photo.jpg","replacement",2));
  Reply(newer,1,"old");
  Reply(newer,2,"replacement");
  Finish(newer);
  Session c(newer,sink,folder,Config());
  assert(c.Run().ok() && c.stats().files_received==1);
  assert(folder.files.at("photo.jpg")=="replacement");

  MemoryStream revoked;
  Start(revoked,{Remote("private.txt","pending",1)});
  Frame(revoked,kMsgClusterConfig,ProtoWriter{});
  Reply(revoked,1,"pending");
  Finish(revoked);
  Session d(revoked,sink,folder,Config());
  assert(!d.Run().ok() && !folder.active && !folder.files.count("private.txt"));

  MemoryStream stalled;
  Start(stalled,{Remote("missing","pending",1)});
  Frame(stalled,kMsgPing,ProtoWriter{});
  Finish(stalled);
  auto cfg=Config();
  cfg.response_timeout=absl::Seconds(0);
  Session e(stalled,sink,folder,cfg);
  assert(e.Run().code()==absl::StatusCode::kDeadlineExceeded && !folder.active);

  // Upload while a two-block download is active. Validate actual wire
  // responses, the second offset, and the empty file/directory updates.
  Folder exchange;
  exchange.files["local.txt"]="from phone";
  std::string big(128*1024,'N');
  auto photo=Remote("album/n8.jpg",big,1);
  auto tail=Remote("unused","end",1).blocks[0];
  tail.offset=photo.size;
  photo.size+=tail.size;
  photo.blocks.push_back(tail);
  auto dir=Remote("album","",1);
  dir.type=1;
  auto empty=Remote("empty.txt","",1);
  auto zero=Remote("unused","x",1).blocks[0];
  zero.size=0;
  std::uint8_t digest[32];
  Sha256String("",digest);
  zero.hash.assign(reinterpret_cast<const char*>(digest),32);
  empty.blocks.push_back(zero);
  auto bad=Remote("bad.txt","bad",1);
  bad.blocks_hash=std::string(32,'z');
  MemoryStream both;
  Start(both,{photo,dir,empty,bad});
  Reply(both,1,big);
  Request req;
  req.id=64;
  req.folder="test";
  req.name="local.txt";
  req.size=10;
  req.hash=Remote("unused","from phone",1).blocks[0].hash;
  ProtoWriter rw;
  EncodeRequest(&rw,req);
  Frame(both,kMsgRequest,rw);
  Reply(both,2,"end");
  Finish(both);
  Session f(both,sink,exchange,Config());
  assert(f.Run().ok() && exchange.dirs.count("album"));
  assert(exchange.files.at("album/n8.jpg")==big+"end");
  assert(exchange.files.at("empty.txt").empty() && !exchange.files.count("bad.txt"));
  assert(f.stats().bytes_received==photo.size && f.stats().bytes_served==10);
  MemoryStream wire;
  wire.in=std::move(both.out);
  Hello h;
  assert(ReceiveHello(wire,&h,absl::InfiniteFuture()).ok());
  int requests=0, responses=0, updates=0;
  while (wire.pos<wire.in.size()) {
    int type,compression;
    std::string body;
    assert(ReceiveMessage(wire,&type,&compression,&body,absl::InfiniteFuture()).ok());
    ProtoReader reader(body);
    if(type==kMsgRequest) {
      Request got;
      assert(DecodeRequest(&reader,&got));
      assert(got.block_no==requests && got.offset==requests*128*1024);
      assert(got.name=="album/n8.jpg" && got.id==requests+1);
      ++requests;
    } else if(type==kMsgResponse) {
      Response got;
      assert(DecodeResponse(&reader,&got));
      assert(got.code==0 && got.id==64 && got.data=="from phone");
      ++responses;
    } else if(type==kMsgIndexUpdate) {
      IndexUpdate got;
      assert(DecodeIndexUpdate(&reader,&got));
      assert(got.prev_sequence==updates+1 && got.last_sequence==updates+2);
      ++updates;
    }
  }
  assert(requests==2 && responses==1 && updates==3);
}

int main(){TransferTests();Folder folder;Sink sink;folder.files["local.txt"]="upload";
  MemoryStream first;Script(first,{Remote("remote.txt","download",1),Remote("../escape","bad",1)},"download");Session a(first,sink,folder,Config());assert(a.Run().ok());assert(folder.files.at("remote.txt")=="download"&&!folder.files.count("../escape"));assert(a.stats().files_received==1);
  MemoryStream f;f.in=first.out;Hello hello;assert(ReceiveHello(f,&hello,absl::InfiniteFuture()).ok());int type,compression;std::string payload;int requests=0,pings=0;while(f.pos<f.in.size()){assert(ReceiveMessage(f,&type,&compression,&payload,absl::InfiniteFuture()).ok());if(type==kMsgRequest)++requests;if(type==kMsgPing)++pings;}assert(requests==1&&pings==0);
  MemoryStream second;Script(second,{Remote("remote.txt","changed",2)},"changed");Session b(second,sink,folder,Config());assert(b.Run().ok()&&folder.files.at("remote.txt")=="changed");
  MemoryStream corrupt;Script(corrupt,{Remote("bad.txt","expected",1)},"tampered");Session c(corrupt,sink,folder,Config());assert(c.Run().ok()&&!folder.files.count("bad.txt")&&!folder.active);
  folder.files["remote.txt"]="local change";MemoryStream conflict;Script(conflict,{Remote("remote.txt","peer change",3)},std::nullopt);Session d(conflict,sink,folder,Config());assert(d.Run().ok()&&folder.files.at("remote.txt")=="local change");
  std::cout<<"SESSION REGRESSION TESTS PASSED\n";
}

// Scripted BEP regression tests; no network or private certificates required.
#include "proto/session.h"
#include "proto/sha256.h"
#include <cassert>
#include <cstring>
#include <iostream>
#include <map>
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
class Sink:public StatusSink{public:void OnLine(std::string_view line)override{std::cout<<line<<'\n';}};
static void Frame(MemoryStream& script,int type,const ProtoWriter& w){assert(SendMessage(script,type,w.data(),absl::InfiniteFuture()).ok());}
static FileInfo Remote(std::string name,std::string data,uint64_t version){FileInfo f;f.name=std::move(name);f.size=data.size();f.block_size=128*1024;f.version.counters.push_back({2,version});f.modified_s=100+version;
  if(!data.empty()){BlockInfo b;b.offset=0;b.size=data.size();uint8_t digest[32];Sha256String(data,digest);b.hash.assign(reinterpret_cast<const char*>(digest),32);f.blocks.push_back(b);}return f;}
static SessionConfig Config(){SessionConfig c;c.folder_id="test";c.local_device_id=std::string(32,'a');c.peer_device_id=std::string(32,'b');c.version_counter_id=1;return c;}
static void Script(MemoryStream& s,std::vector<FileInfo> peer,std::optional<std::string> response){Hello hello;hello.device_name="Test";assert(SendHello(s,hello,absl::InfiniteFuture()).ok());ClusterConfig cc;ClusterConfigFolder cf;cf.id="test";cf.device_ids={Config().local_device_id,Config().peer_device_id};cc.folders.push_back(cf);ProtoWriter cw0;EncodeClusterConfig(&cw0,cc);Frame(s,kMsgClusterConfig,cw0);Index idx;idx.folder="test";idx.files=std::move(peer);ProtoWriter w;EncodeIndex(&w,idx);Frame(s,kMsgIndex,w);if(response){Response r;r.id=1;r.data=*response;ProtoWriter w;EncodeResponse(&w,r);Frame(s,kMsgResponse,w);}ProtoWriter ping;Frame(s,kMsgPing,ping);CloseMessage close;close.reason="done";ProtoWriter cw;EncodeClose(&cw,close);Frame(s,kMsgClose,cw);s.in=std::move(s.out);s.out.clear();}
int main(){Folder folder;Sink sink;folder.files["local.txt"]="upload";
  MemoryStream first;Script(first,{Remote("remote.txt","download",1),Remote("../escape","bad",1)},"download");Session a(first,sink,folder,Config());assert(a.Run().ok());assert(folder.files.at("remote.txt")=="download"&&!folder.files.count("../escape"));assert(a.stats().files_received==1);
  MemoryStream f;f.in=first.out;Hello hello;assert(ReceiveHello(f,&hello,absl::InfiniteFuture()).ok());int type,compression;std::string payload;int requests=0,pings=0;while(f.pos<f.in.size()){assert(ReceiveMessage(f,&type,&compression,&payload,absl::InfiniteFuture()).ok());if(type==kMsgRequest)++requests;if(type==kMsgPing)++pings;}assert(requests==1&&pings==0);
  MemoryStream second;Script(second,{Remote("remote.txt","changed",2)},"changed");Session b(second,sink,folder,Config());assert(b.Run().ok()&&folder.files.at("remote.txt")=="changed");
  MemoryStream corrupt;Script(corrupt,{Remote("bad.txt","expected",1)},"tampered");Session c(corrupt,sink,folder,Config());assert(c.Run().ok()&&!folder.files.count("bad.txt")&&!folder.active);
  folder.files["remote.txt"]="local change";MemoryStream conflict;Script(conflict,{Remote("remote.txt","peer change",3)},std::nullopt);Session d(conflict,sink,folder,Config());assert(d.Run().ok()&&folder.files.at("remote.txt")=="local change");
  std::cout<<"SESSION REGRESSION TESTS PASSED\n";
}

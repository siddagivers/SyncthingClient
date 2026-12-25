#include "proto/session.h"

#include <chrono>
#include "absl/time/clock.h"
#include <algorithm>
#include <limits>
#include <cstring>

#include "proto/deviceid.h"
#include "proto/sha256.h"

namespace bep {
namespace {

std::int64_t NowNanos() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::int64_t NowSeconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace

Session::Session(ByteStream& io, StatusSink& sink, FolderSource& folder,
                 const SessionConfig& config)
    : io_(io), sink_(sink), folder_(folder), config_(config) {}

bool Session::IsValidName(const std::string& name) {
  if (name.empty() || name.size()>768 || name.front()=='/' || name.back()=='/') return false;
  for (unsigned char c:name) if(c<32 || c==127 || c=='\\' || c==':' || c=='*' || c=='?' || c=='"' || c=='<' || c=='>' || c=='|') return false;
  std::size_t pos=0;
  while(pos<name.size()) {
    auto next=name.find('/',pos);
    auto part=name.substr(pos,next==std::string::npos?next:next-pos);
    if(part.empty() || part=="." || part==".." || part.back()==' ' || part.back()=='.' || part.front()=='.') return false;
    if(next==std::string::npos)break;
    pos=next+1;
  }
  return true;
}

absl::Status Session::ExchangeHello() {
  Hello ours;
  ours.device_name = config_.device_name;
  ours.client_name = config_.client_name;
  ours.client_version = config_.client_version;
  ours.num_connections = 1;
  ours.timestamp = NowNanos();

  absl::Status s = SendHello(io_, ours,
                             absl::Now() + config_.handshake_timeout);
  if (!s.ok()) return s;

  Hello theirs;
  s = ReceiveHello(io_, &theirs, absl::Now() + config_.handshake_timeout);
  if (!s.ok()) return s;

  ++stats_.hello_exchanges;
  sink_.OnLine("Hello from peer:");
  sink_.OnLine("  device: " + (theirs.device_name.empty()
                                   ? std::string("(unnamed)")
                                   : theirs.device_name));
  sink_.OnLine("  client: " + theirs.client_name + " " +
               theirs.client_version);
  if (theirs.timestamp != 0) {
    sink_.OnLine("  ts: " + std::to_string(theirs.timestamp));
  }

  // Syncthing's connection state machine starts in stateInitial and only
  // accepts other messages after a ClusterConfig arrives (protocol.go:
  // "invalid state 0" otherwise). It must be a PRIMARY one (secondary is
  // ignored entirely - model.go ClusterConfig), listing every folder we
  // serve together with the device info of both endpoints, or Syncthing
  // rejects it (errMissingRemoteInClusterConfig / errMissingLocalInCluster-
  // Config). Processing our primary ClusterConfig is also what makes
  // Syncthing register an index handler for this connection; without it our
  // Index arrives with "folder is not running" and the connection dies.
  if (config_.local_device_id.size() != 32 ||
      config_.peer_device_id.size() != 32) {
    return absl::InvalidArgumentError(
        "32-byte device IDs (own and peer) required for ClusterConfig");
  }
  ClusterConfig cc;
  ClusterConfigFolder folder;
  folder.id = config_.folder_id;
  folder.device_ids.push_back(config_.peer_device_id);
  folder.device_ids.push_back(config_.local_device_id);
  cc.folders.push_back(std::move(folder));
  ProtoWriter w;
  EncodeClusterConfig(&w, cc);
  s = SendMessage(io_, kMsgClusterConfig, w.data(),
                  absl::Now() + config_.handshake_timeout);
  if (!s.ok()) return s;
  sink_.OnLine("Sent ClusterConfig (primary): folder=" + config_.folder_id);
  // Wait for the peer's primary folder configuration before advertising our
  // index. A proto3 omitted message type is ClusterConfig (zero), not Ping.
  const auto deadline=absl::Now()+config_.handshake_timeout;
  for(;;){
    int type=0,compression=0;std::string payload;
    s=ReceiveMessage(io_,&type,&compression,&payload,deadline);if(!s.ok())return s;
    if(type==kMsgPing)continue;
    if(type==kMsgClose){CloseMessage close;ProtoReader r(payload);DecodeClose(&r,&close);return absl::UnavailableError("peer closed during ClusterConfig: "+close.reason);}
    if(type!=kMsgClusterConfig)return absl::FailedPreconditionError("peer sent data before ClusterConfig");
    ProtoReader r(payload);bool secondary=false,shared=false;int field=0,wire=0;
    while(!r.Done()&&r.ReadTag(&field,&wire)){
      if(field==2&&wire==kWireVarint){std::uint64_t v=0;if(!r.ReadVarint(&v))break;secondary=v!=0;}
      else if(field==1&&wire==kWireBytes){std::string data;if(!r.ReadBytes(&data))break;ProtoReader folder(data);std::string id;bool local=false,peer=false;
        std::uint64_t folder_type=0, stop_reason=0;
        int f=0,w=0;
        while(!folder.Done()&&folder.ReadTag(&f,&w)){
          if(f==1&&w==kWireBytes){if(!folder.ReadBytes(&id))break;}
          else if(f==3&&w==kWireVarint){if(!folder.ReadVarint(&folder_type))break;}
          else if(f==7&&w==kWireVarint){if(!folder.ReadVarint(&stop_reason))break;}
          else if(f==16&&w==kWireBytes){std::string bytes;if(!folder.ReadBytes(&bytes))break;ProtoReader dev(bytes);int d=0,t=0;while(!dev.Done()&&dev.ReadTag(&d,&t)){if(d==1&&t==kWireBytes){std::string device;if(!dev.ReadBytes(&device))break;local|=device==config_.local_device_id;peer|=device==config_.peer_device_id;}else if(!dev.SkipField(t))break;}if(!dev.ok())return absl::DataLossError("malformed peer device config");}
          else if(!folder.SkipField(w))break;
        }
        if(!folder.ok())return absl::DataLossError("malformed peer folder config");
        if (id==config_.folder_id) {
          if (stop_reason!=0) return absl::FailedPreconditionError("PC folder stopped or paused: "+id);
          if (folder_type!=0) return absl::FailedPreconditionError("Set PC folder to Send & Receive: "+id);
          shared=local && peer;
        }
      }else if(!r.SkipField(wire))break;
    }
    if(!r.ok())return absl::DataLossError("malformed peer ClusterConfig");
    if(secondary)continue;
    if(!shared)return absl::FailedPreconditionError("folder not shared with both device IDs: "+config_.folder_id);
    sink_.OnLine("Peer ClusterConfig confirmed: "+config_.folder_id);
    return absl::OkStatus();
  }
}

namespace {
// Return 1 if a dominates b, -1 if b dominates a, 0 if equal, 2 if concurrent.
int VersionCompare(const VersionVector& a,const VersionVector& b){
  std::map<std::uint64_t,std::uint64_t> aa,bb;
  for(auto c:a.counters)aa[c.id]=std::max(aa[c.id],c.value);
  for(auto c:b.counters)bb[c.id]=std::max(bb[c.id],c.value);
  bool greater=false,less=false;
  for(auto [id,v]:aa){greater|=v>bb[id];less|=v<bb[id];}
  for(auto [id,v]:bb)less|=v>aa[id];
  return greater&&less?2:greater?1:less?-1:0;
}
std::string BlocksHash(const FileInfo& file) {
  Sha256 hash;
  for (const auto& block : file.blocks) hash.Update(block.hash);
  std::uint8_t digest[32];
  hash.Final(digest);
  return std::string(reinterpret_cast<const char*>(digest), 32);
}

bool SameBlocks(const FileInfo& a,const FileInfo& b){
  if(a.type!=b.type||a.size!=b.size||a.blocks.size()!=b.blocks.size())return false;
  for(size_t i=0;i<a.blocks.size();++i)if(a.blocks[i].hash!=b.blocks[i].hash||a.blocks[i].size!=b.blocks[i].size||a.blocks[i].offset!=b.blocks[i].offset)return false;
  return true;
}
void Increment(VersionVector& v,std::uint64_t id,std::int64_t sec){
  for(auto& c:v.counters)if(c.id==id){if(c.value<std::numeric_limits<std::uint64_t>::max())++c.value; return;}
  v.counters.push_back({id,static_cast<std::uint64_t>(std::max<std::int64_t>(1,sec))});
  std::sort(v.counters.begin(),v.counters.end(),[](auto a,auto b){return a.id<b.id;});
}
}
absl::Status Session::SaveState(){
  Index state;state.folder=config_.folder_id+":"+config_.local_device_id;
  for(const auto& [name,f]:local_)state.files.push_back(f);
  return folder_.SaveState(state);
}
absl::Status Session::AdvertiseIndex(bool initial){
  std::vector<FolderSource::Entry> scanned;
  auto s=folder_.Scan(&scanned);if(!s.ok())return s;
  Index idx;idx.folder=config_.folder_id;
  auto previous_sequence=sequence_;
  std::map<std::string,FolderSource::Entry> current_entries;
  std::map<std::string,FileInfo> fresh;
  for(const auto& e:scanned){
    if(!IsValidName(e.name)||e.size<0)continue;
    FileInfo f;f.name=e.name;f.type=e.is_directory?1:0;f.size=e.is_directory?0:e.size;
    f.modified_s=e.modified_s;f.permissions=e.is_directory?0755:config_.permissions;f.no_permissions=true;
    auto old=local_.find(e.name);
    f.block_size=static_cast<int>(config_.block_size);
    if(f.size==0&&!e.is_directory){BlockInfo empty;std::uint8_t digest[32];Sha256String("",digest);empty.hash.assign(reinterpret_cast<const char*>(digest),32);f.blocks.push_back(std::move(empty));}
    if(old!=local_.end()&&old->second.block_size>=128*1024&&static_cast<unsigned>(old->second.block_size)<=config_.max_request_size)f.block_size=old->second.block_size;
    for(std::uint64_t off=0;off<static_cast<std::uint64_t>(f.size);){
      auto want=static_cast<std::uint32_t>(std::min<std::uint64_t>(f.block_size,f.size-off));
      auto data=folder_.ReadBlock(e.name,off,want);
      if(!data.ok())return data.status();
      if(data->size()!=want)return absl::DataLossError("short read during scan: "+e.name);
      std::uint8_t digest[32];Sha256Bytes(data->data(),data->size(),digest);
      BlockInfo block;block.offset=off;block.size=want;block.hash.assign(reinterpret_cast<const char*>(digest),32);f.blocks.push_back(std::move(block));off+=want;++stats_.blocks_computed;
    }
    if (!e.is_directory) f.blocks_hash=BlocksHash(f);
    bool unchanged=old!=local_.end()&&SameBlocks(f,old->second);
    if(old!=local_.end())f.version=old->second.version;
    if(unchanged){f.modified_s=old->second.modified_s;f.modified_ns=old->second.modified_ns;f.modified_by=old->second.modified_by;f.sequence=old->second.sequence;}
    else {Increment(f.version,config_.version_counter_id,e.modified_s?e.modified_s:NowSeconds());f.modified_by=config_.version_counter_id;}
    if(initial||!unchanged){f.sequence=++sequence_;idx.files.push_back(f);}
    fresh.emplace(e.name,f);current_entries.emplace(e.name,e);
  }
  // No explicit tombstones in this experimental client. Preserve metadata
  // for temporarily unavailable files.
  for(auto& [name,f]:local_)if(!fresh.count(name))fresh.emplace(name,f);
  local_=std::move(fresh);entries_=std::move(current_entries);
  if(!initial&&idx.files.empty())return absl::OkStatus();
  s=SaveState();if(!s.ok())return s;
  idx.last_sequence=sequence_;ProtoWriter w;
  if(initial)EncodeIndex(&w,idx);else {IndexUpdate update;update.folder=idx.folder;update.files=std::move(idx.files);update.last_sequence=sequence_;update.prev_sequence=previous_sequence;EncodeIndexUpdate(&w,update);}
  s=SendMessage(io_,initial?kMsgIndex:kMsgIndexUpdate,w.data(),absl::Now()+config_.idle_timeout);
  if(s.ok() && initial) sink_.OnIndexSent();
  if(s.ok())sink_.OnLine(initial?"Sent index: folder="+config_.folder_id+", "+std::to_string(entries_.size())+" files":"Sent local index update");
  stats_.files_indexed=static_cast<int>(entries_.size());stats_.bytes_indexed=0;for(auto& [name,e]:entries_)stats_.bytes_indexed+=e.size;
  return s;
}

absl::Status Session::QueueRemote(const std::string& folder,
                                  const std::vector<FileInfo>& files) {
  if (!folder_.CanReceive() || folder != config_.folder_id) return absl::OkStatus();
  for (const auto& f : files) {
    // Each new index entry supersedes the last offer for this path. A
    // response to a revoked request may still arrive; its ID is now stale.
    pending_.erase(f.name);
    if (receiving_ && receiving_->name == f.name) {
      folder_.AbortReceive();
      receiving_.reset();
      sink_.OnLine("PC index changed during transfer: " + f.name);
    }
    if (f.deleted || f.invalid || !IsValidName(f.name) ||
        (f.type != 0 && f.type != 1) || f.size < 0 ||
        f.size > 0x7fffffff || f.version.counters.empty()) continue;
    if (f.type == 1 && (f.size || !f.blocks.empty())) continue;
    if (f.type == 0 && f.blocks.empty()) {
      sink_.OnLine("Missing remote block list: " + f.name);
      continue;
    }
    std::int64_t total = 0;
    bool valid = true;
    for (const auto& b : f.blocks) {
      if (f.size == 0 && f.blocks.size() == 1 && b.size == 0 && b.offset == 0) {
        std::uint8_t digest[32];
        Sha256String("", digest);
        valid = b.hash == std::string(reinterpret_cast<const char*>(digest), 32);
        continue;
      }
      if (b.offset != total || b.size <= 0 ||
          static_cast<unsigned>(b.size) > config_.max_request_size ||
          b.hash.size() != 32 || b.size > f.size - total) {
        valid = false;
        break;
      }
      total += b.size;
    }
    if (!valid || total != f.size ||
        (!f.blocks_hash.empty() && f.type == 0 && f.blocks_hash != BlocksHash(f))) {
      sink_.OnLine("Invalid/unsupported remote blocks: " + f.name);
      continue;
    }
    auto old = local_.find(f.name);
    if (old != local_.end() && entries_.count(f.name)) {
      if (old->second.type != f.type) {
        sink_.OnLine("File/directory conflict: " + f.name);
        continue;
      }
      auto relation = VersionCompare(f.version, old->second.version);
      if (relation == 2) {
        sink_.OnLine("Conflict (kept local): " + f.name);
        continue;
      }
      if (relation <= 0) continue;
    }
    pending_[f.name] = f;
  }
  return NextDownload();
}

absl::Status Session::RequestBlock() {
  const auto& block = receiving_->blocks[next_block_];
  Request req;
  req.id = ++request_id_;
  req.folder = config_.folder_id;
  req.name = receiving_->name;
  req.offset = block.offset;
  req.size = block.size;
  req.hash = block.hash;
  req.block_no = static_cast<std::int32_t>(next_block_);
  ProtoWriter writer;
  EncodeRequest(&writer, req);
  auto s = SendMessage(io_, kMsgRequest, writer.data(), absl::Now()+config_.idle_timeout);
  response_deadline_ = absl::Now() + config_.response_timeout;
  return s;
}

absl::Status Session::NextDownload(){
  if(receiving_)return absl::OkStatus();
  while(!pending_.empty()){
    auto it=pending_.begin();receiving_=std::move(it->second);pending_.erase(it);next_block_=0;
    auto local=local_.find(receiving_->name);
    if(local!=local_.end()&&entries_.count(receiving_->name)&&VersionCompare(receiving_->version,local->second.version)!=1){receiving_.reset();continue;}
    if (receiving_->type == 1) {
      auto s = CommitDownload();
      if (!s.ok()) return s;
      continue;
    }
    auto s=folder_.BeginReceive(*receiving_);
    if(!s.ok()){sink_.OnLine("Download open failed: "+std::string(s.message()));folder_.AbortReceive();receiving_.reset();continue;}
    sink_.OnLine("Receiving: "+receiving_->name);
    if(receiving_->size==0){s=CommitDownload();if(!s.ok())return s;continue;}
    return RequestBlock();
  }
  return absl::OkStatus();
}
absl::Status Session::CommitDownload(){
  FileInfo f=std::move(*receiving_);receiving_.reset();
  auto old=local_.find(f.name);const FileInfo* expected=old!=local_.end()&&entries_.count(f.name)?&old->second:nullptr;
  auto s = f.type == 1 ? folder_.EnsureDirectory(f.name)
                       : folder_.CommitReceive(f,expected);
  if(!s.ok()){folder_.AbortReceive();sink_.OnLine("Receive commit failed: "+std::string(s.message()));return absl::OkStatus();}
  f.sequence=++sequence_;f.no_permissions=true;
  local_[f.name]=f;FolderSource::Entry e;e.name=f.name;e.is_directory=f.type==1;e.size=f.size;e.modified_s=f.modified_s;entries_[f.name]=e;
  ++stats_.files_received;stats_.bytes_received+=f.size;
  s=SaveState();if(!s.ok())return s;
  IndexUpdate idx;idx.folder=config_.folder_id;idx.prev_sequence=sequence_-1;idx.last_sequence=sequence_;idx.files.push_back(f);ProtoWriter w;EncodeIndexUpdate(&w,idx);
  s=SendMessage(io_,kMsgIndexUpdate,w.data(),absl::Now()+config_.idle_timeout);
  if(s.ok())sink_.OnLine("Received and verified: "+f.name);
  return s;
}
absl::Status Session::HandleResponse(const Response& response){
  if(!receiving_||response.id!=request_id_)return absl::OkStatus();
  const auto& b=receiving_->blocks[next_block_];std::uint8_t digest[32];Sha256String(response.data,digest);
  if(response.code!=kErrorNoError||response.data.size()!=static_cast<size_t>(b.size)||b.hash!=std::string(reinterpret_cast<const char*>(digest),32)){
    sink_.OnLine("Rejected corrupt or failed block: "+receiving_->name);folder_.AbortReceive();receiving_.reset();return NextDownload();
  }
  auto s=folder_.WriteReceive(b.offset,response.data);
  if(!s.ok()){sink_.OnLine("Download write failed: "+std::string(s.message()));folder_.AbortReceive();receiving_.reset();return NextDownload();}
  if(++next_block_>=receiving_->blocks.size()){s=CommitDownload();if(!s.ok())return s;return NextDownload();}
  return RequestBlock();
}

absl::Status Session::HandleRequest(const Request& req) {
  Response resp;
  resp.id = req.id;

  if (req.folder != config_.folder_id) {
    sink_.OnLine("Request for unknown folder: " + req.folder);
    resp.code = kErrorNoSuchFile;
  } else if (!IsValidName(req.name)) {
    sink_.OnLine("Request with invalid name rejected: " + req.name);
    resp.code = kErrorNoSuchFile;
  } else if (entries_.find(req.name) == entries_.end()) {
    sink_.OnLine("Request for unknown file: " + req.name);
    resp.code = kErrorNoSuchFile;
  } else if (req.size <= 0 ||
             static_cast<std::uint32_t>(req.size) > config_.max_request_size) {
    sink_.OnLine("Request size out of range: " + std::to_string(req.size));
    resp.code = kErrorGeneric;
  } else if (req.offset < 0 || entries_.at(req.name).is_directory || req.offset>entries_.at(req.name).size || req.size>entries_.at(req.name).size-req.offset) {
    resp.code = kErrorGeneric;
  } else {
    absl::StatusOr<std::vector<std::uint8_t>> data = folder_.ReadBlock(
        req.name, static_cast<std::uint64_t>(req.offset),
        static_cast<std::uint32_t>(req.size));
    if (!data.ok()) {
      sink_.OnLine("Read failed for " + req.name + ": " +
                   std::string(data.status().message()));
      resp.code = kErrorGeneric;
    } else if (data->size()!=static_cast<size_t>(req.size)) {
      resp.code=kErrorInvalidFile;
    } else if (!req.hash.empty()) {
      std::uint8_t digest[32];
      Sha256Bytes(data->data(), data->size(), digest);
      std::string got(reinterpret_cast<const char*>(digest), 32);
      if (got != req.hash) {
        sink_.OnLine("Hash mismatch for " + req.name + " @" +
                     std::to_string(req.offset) + ": file changed since index");
        resp.code = kErrorInvalidFile;
      } else {
        resp.data.assign(reinterpret_cast<const char*>(data->data()),
                         data->size());
        resp.code = kErrorNoError;
      }
    } else {
      resp.data.assign(reinterpret_cast<const char*>(data->data()),
                       data->size());
      resp.code = kErrorNoError;
    }
  }

  ProtoWriter w;
  EncodeResponse(&w, resp);
  absl::Status s = SendMessage(io_, kMsgResponse, w.data(),
                               absl::Now() + config_.idle_timeout);
  if (!s.ok()) return s;

  ++stats_.requests_served;
  if (resp.code == kErrorNoError) {
    stats_.bytes_served += static_cast<std::int64_t>(resp.data.size());
    sink_.OnLine("Served request #" + std::to_string(req.id) + ": " +
                 req.name + " @" + std::to_string(req.offset) + " + " +
                 std::to_string(resp.data.size()) + " bytes");
  } else {
    sink_.OnLine("Request #" + std::to_string(req.id) + " (" + req.name +
                 ") failed with code " + std::to_string(resp.code));
  }
  return absl::OkStatus();
}

absl::Status Session::HandleMessage(int type, const std::string& payload) {
  ++stats_.messages_received;
  switch (type) {
    case kMsgIndex: {
      ProtoReader r(payload);
      Index idx;
      if (!DecodeIndex(&r, &idx)) {
        return absl::InvalidArgumentError("bad Index message");
      }
      sink_.OnLine("Peer index: folder=" + idx.folder + ", " +
                   std::to_string(idx.files.size()) + " files");
      return QueueRemote(idx.folder,idx.files);
    }
    case kMsgIndexUpdate: {
      ProtoReader r(payload);
      IndexUpdate idx;
      if (!DecodeIndexUpdate(&r, &idx)) {
        return absl::InvalidArgumentError("bad IndexUpdate message");
      }
      sink_.OnLine("Peer index update: folder=" + idx.folder + ", " +
                   std::to_string(idx.files.size()) + " files");
      return QueueRemote(idx.folder,idx.files);
    }
    case kMsgRequest: {
      ProtoReader r(payload);
      Request req;
      if (!DecodeRequest(&r, &req)) {
        return absl::InvalidArgumentError("bad Request message");
      }
      return HandleRequest(req);
    }
    case kMsgResponse: {
      ProtoReader r(payload);
      Response resp;
      if (!DecodeResponse(&r, &resp)) {
        return absl::InvalidArgumentError("bad Response message");
      }
      return HandleResponse(resp);
    }
    case kMsgPing:
      // Ping is a notification, not a ping-pong request.
      return absl::OkStatus();
    case kMsgClose: {
      ProtoReader r(payload);
      CloseMessage msg;
      DecodeClose(&r, &msg);  // reason is best-effort
      sink_.OnLine("Peer closed: " +
                   (msg.reason.empty() ? std::string("(no reason)")
                                       : msg.reason));
      peer_closed_=true;
      return absl::OkStatus();
    }
    case kMsgClusterConfig:
      // A replacement may unshare or pause our folder. Re-negotiate before
      // serving another block or committing a pending download.
      return absl::FailedPreconditionError("PC sharing changed; reconnecting");
    case kMsgDownloadProgress:
      // Temporary blocks on the peer are not used.
      return absl::OkStatus();
    default: {
      char buf[32];
      // Unknown message types close the connection, matching Syncthing.
      static const char kHex[] = "0123456789abcdef";
      std::string hex;
      hex.push_back(kHex[(type >> 4) & 0xF]);
      hex.push_back(kHex[type & 0xF]);
      (void)buf;
      return absl::InvalidArgumentError("unknown message type 0x" + hex);
    }
  }
}

absl::Status Session::Run() {
  sink_.OnLine("Session start (folder " + config_.folder_id + ")");
  absl::Status s = ExchangeHello();
  if (!s.ok()) {
    stats_.last_error = std::string(s.message());
    return s;
  }

  struct Cleanup { FolderSource& folder; ~Cleanup(){folder.AbortReceive();} } cleanup{folder_};
  Index saved;
  s=folder_.LoadState(&saved);if(!s.ok())return s;
  if(saved.folder==config_.folder_id+":"+config_.local_device_id)for(auto& f:saved.files)if(IsValidName(f.name))local_[f.name]=std::move(f);
  s=AdvertiseIndex();if(!s.ok())return s;
  auto last_activity=absl::Now();
  auto next_ping=last_activity+config_.ping_interval;
  auto next_scan=last_activity+absl::Seconds(60);
  for(;;){
    auto now=absl::Now();
    if (receiving_ && now >= response_deadline_)
      return absl::DeadlineExceededError("PC block response timed out: "+receiving_->name);
    if(now-last_activity>=config_.idle_timeout)return absl::DeadlineExceededError("BEP idle timeout");
    if(now>=next_scan && !receiving_){s=AdvertiseIndex(false);if(!s.ok())return s;next_scan=absl::Now()+absl::Seconds(60);}
    if(now>=next_ping){ProtoWriter w;s=SendMessage(io_,kMsgPing,w.data(),absl::Now()+absl::Seconds(30));if(!s.ok())return s;++stats_.pings_sent;next_ping=absl::Now()+config_.ping_interval;}
    absl::Time deadline=std::min(next_ping,last_activity+config_.idle_timeout);
    deadline=std::min(deadline,receiving_ ? response_deadline_ : next_scan);
    int type=0,compression=0;std::string payload;
    s=ReceiveMessage(io_,&type,&compression,&payload,deadline);
    if(!s.ok()){
      if(s.code()==absl::StatusCode::kDeadlineExceeded)continue;
      stats_.last_error=std::string(s.message());return s;
    }
    last_activity=absl::Now();s=HandleMessage(type,payload);
    if(!s.ok()){stats_.last_error=std::string(s.message());return s;}
    if(peer_closed_)return absl::OkStatus();
  }
}

} // namespace bep

// SPDX-License-Identifier: CPAL-1.0
// Private SRP/4 recovery and cache storage; legacy journals are untouched.
#pragma once
#include "srp4_wire.hpp"
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace sr::v4::detail {
inline void leaf_name(const std::string& name) {
  if(name.empty() || name.front()=='.' || name.size()>180 || !safe_leaf(name))
    throw Error("SRP/4 remote name must be a visible leaf filename of at most 180 bytes");
}
inline struct stat private_file(int fd,const std::string& label) {
  struct stat st{};
  if(fstat(fd,&st)<0) throw Error(errno_text("stat "+label));
  if(!S_ISREG(st.st_mode) || st.st_nlink!=1 || st.st_uid!=geteuid() || (st.st_mode&077))
    throw Error(label+" must be an owner-only regular file with one link");
  return st;
}
inline Bytes read_hint(int fd,uint64_t offset,uint64_t length,const Digest& digest) {
  Bytes bytes(length);pread_all(fd,bytes.data(),bytes.size(),offset);
  if(chunk_digest(bytes)!=digest) return {};
  return bytes;
}

class Target {
  Fd directory_,lock_,file_,state_;
  std::string name_,part_,state_name_;
  Geometry geometry_;
public:
  Target(int directory,const std::string& name,const Geometry& geometry,const Digest& generation):
    directory_(directory),name_(name),part_("."+name+".srp4.part"),
    state_name_("."+name+".srp4.state"),geometry_(geometry) {
    if(directory_.get()<0) throw Error(errno_text("open SRP/4 destination directory"));
    leaf_name(name);
    auto lock_name="."+name+".srp4.lock";
    lock_.reset(openat(directory_.get(),lock_name.c_str(),O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600));
    if(lock_.get()<0) throw Error(errno_text("open SRP/4 destination lock"));
    private_file(lock_.get(),"SRP/4 destination lock");
    if(flock(lock_.get(),LOCK_EX|LOCK_NB)<0) throw Error("another transfer owns this SRP/4 destination");
    struct stat st{};
    if(fstatat(directory_.get(),name.c_str(),&st,AT_SYMLINK_NOFOLLOW)==0)
      throw Error("destination exists; refusing to overwrite "+name);
    if(errno!=ENOENT) throw Error(errno_text("check SRP/4 destination"));
    bool had_part=fstatat(directory_.get(),part_.c_str(),&st,AT_SYMLINK_NOFOLLOW)==0;
    if(!had_part && errno!=ENOENT) throw Error(errno_text("check SRP/4 partial"));
    if(had_part && (!S_ISREG(st.st_mode) || st.st_size<0 || uint64_t(st.st_size)!=geometry.size))
      throw Error("SRP/4 partial geometry or type differs; preserved");
    file_.reset(openat(directory_.get(),part_.c_str(),O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600));
    if(file_.get()<0) throw Error(errno_text("open SRP/4 partial"));
    private_file(file_.get(),"SRP/4 partial");
    if(!had_part && ftruncate(file_.get(),off_t(geometry.size))<0)
      throw Error(errno_text("size SRP/4 partial"));
    state_.reset(openat(directory_.get(),state_name_.c_str(),O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600));
    if(state_.get()<0) throw Error(errno_text("open SRP/4 state"));
    st=private_file(state_.get(),"SRP/4 state");
    Encoder header;header.bytes("SRP4ST01",8);header.bytes(generation.data(),32);
    header.u64(geometry.size);header.u64(geometry.block);header.u64(geometry.count);
    const auto state_size=64+geometry.count*33;
    if(st.st_size==0 || !had_part) {
      // Orphan state cannot authorize bytes in a newly created partial.
      if(ftruncate(state_.get(),0)<0 || ftruncate(state_.get(),off_t(state_size))<0)
        throw Error(errno_text("initialize SRP/4 state"));
      pwrite_all(state_.get(),header.data.data(),header.data.size(),0);
    } else {
      if(st.st_size<64 || uint64_t(st.st_size)!=state_size)
        throw Error("SRP/4 state geometry differs; preserved");
      Bytes previous(64);pread_all(state_.get(),previous.data(),previous.size(),0);
      if(previous!=header.data) throw Error("SRP/4 saved generation or geometry differs; partial preserved");
    }
  }
  Bytes hint(uint64_t index,const Digest& digest) {
    Bytes record(33);pread_all(state_.get(),record.data(),record.size(),64+index*33);
    if(record[0]!=1 || CRYPTO_memcmp(record.data()+1,digest.data(),32)!=0) return {};
    return read_hint(file_.get(),geometry_.offset(index),geometry_.length(index),digest);
  }
  void store(uint64_t index,const Bytes& bytes,const Digest& digest) {
    pwrite_all(file_.get(),bytes.data(),bytes.size(),geometry_.offset(index));
    Encoder record;record.u8(1);record.bytes(digest.data(),32);
    pwrite_all(state_.get(),record.data.data(),record.data.size(),64+index*33);
  }
  void publish() {
    if(fdatasync(file_.get())<0) throw Error(errno_text("sync verified SRP/4 file"));
    // Link the opened inode, not a pathname that might have been replaced.
    const auto opened="/proc/self/fd/"+std::to_string(file_.get());
    if(linkat(AT_FDCWD,opened.c_str(),directory_.get(),name_.c_str(),AT_SYMLINK_FOLLOW)<0)
      throw Error(errno_text("publish SRP/4 file without overwrite"));
    if(fsync(directory_.get())<0)
      throw Error(errno_text("SRP/4 destination published; directory durability failed"));
    struct stat opened_stat{},path_stat{};
    if(fstat(file_.get(),&opened_stat)<0 ||
       fstatat(directory_.get(),part_.c_str(),&path_stat,AT_SYMLINK_NOFOLLOW)<0 ||
       opened_stat.st_dev!=path_stat.st_dev || opened_stat.st_ino!=path_stat.st_ino)
      throw Error("SRP/4 destination published; partial pathname changed before cleanup");
    if(unlinkat(directory_.get(),part_.c_str(),0)<0 ||
       unlinkat(directory_.get(),state_name_.c_str(),0)<0 || fsync(directory_.get())<0)
      throw Error(errno_text("SRP/4 destination published; completion cleanup durability failed"));
  }
};

class DiskCache {
  Fd directory_;
  std::string prefix_;
public:
  DiskCache(const std::string& path,const Digest& generation):prefix_("srp4-"+hex(generation)+"-") {
    if(path.empty()) throw Error("SRP/4 --cache requires a directory");
    if(mkdir(path.c_str(),0700)<0 && errno!=EEXIST) throw Error(errno_text("create SRP/4 cache"));
    directory_.reset(open(path.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
    if(directory_.get()<0) throw Error(errno_text("open SRP/4 cache"));
    struct stat st{};
    if(fstat(directory_.get(),&st)<0) throw Error(errno_text("stat SRP/4 cache"));
    if(st.st_uid!=geteuid() || (st.st_mode&077)) throw Error("SRP/4 cache must be an owner-only directory");
  }
  Bytes hint(uint64_t index,uint64_t length,const Digest& digest) {
    const auto name=prefix_+std::to_string(index)+".block";
    Fd file(openat(directory_.get(),name.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));
    if(file.get()<0) {
      if(errno==ENOENT) return {};
      throw Error(errno_text("open cached SRP/4 block"));
    }
    auto st=private_file(file.get(),"cached SRP/4 block");
    if(st.st_size<0 || uint64_t(st.st_size)!=length) return {};
    return read_hint(file.get(),0,length,digest);
  }
  void store(uint64_t index,const Bytes& bytes) {
    const auto name=prefix_+std::to_string(index)+".block";
    const auto random=random_bytes(8);
    const auto temporary=name+".tmp-"+hex(random.data(),random.size());
    Fd file(openat(directory_.get(),temporary.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600));
    if(file.get()<0) throw Error(errno_text("create cached SRP/4 block"));
    try {
      write_all_fd(file.get(),bytes.data(),bytes.size());
      if(renameat(directory_.get(),temporary.c_str(),directory_.get(),name.c_str())<0)
        throw Error(errno_text("retain cached SRP/4 block"));
    } catch(...) {unlinkat(directory_.get(),temporary.c_str(),0);throw;}
  }
};
}

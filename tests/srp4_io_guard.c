// SPDX-License-Identifier: CPAL-1.0
// Deterministic read barrier and durability fault for independent native tests.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int selected(int fd) {
  const char* target=getenv("SRP4_TEST_GUARD_PATH");
  if(!target) return 0;
  char path[64],actual[4096];snprintf(path,sizeof(path),"/proc/self/fd/%d",fd);
  ssize_t n=readlink(path,actual,sizeof(actual)-1);
  if(n<0) return 0;
  actual[n]=0;return !strcmp(actual,target);
}
ssize_t pread64(int fd,void* buffer,size_t count,off64_t offset) {
  static ssize_t (*next)(int,void*,size_t,off64_t);
  if(!next) *(void**)(&next)=dlsym(RTLD_NEXT,"pread64");
  const char* minimum=getenv("SRP4_TEST_MIN_OFFSET");
  if(minimum && selected(fd) && offset<strtoll(minimum,NULL,10)) {errno=EIO;return -1;}
  return next(fd,buffer,count,offset);
}
int fsync(int fd) {
  static int (*next)(int);
  if(!next) *(void**)(&next)=dlsym(RTLD_NEXT,"fsync");
  if(getenv("SRP4_TEST_FAIL_FSYNC") && selected(fd)) {errno=EIO;return -1;}
  return next(fd);
}

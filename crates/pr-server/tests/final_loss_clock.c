// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
// Optional clock for final_loss.rs: cc -shared -fPIC -o clock.so final_loss_clock.c -ldl
// then LD_PRELOAD=clock.so PR_CLOCK=<file of 8 zero bytes>.
#define _GNU_SOURCE
#include <time.h>
#include <sys/time.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
static volatile long *off;
static long get(void){
  if(!off){const char*p=getenv("PR_CLOCK");if(!p)return 0;int f=open(p,O_RDWR);if(f<0)return 0;
    void*m=mmap(0,8,PROT_READ|PROT_WRITE,MAP_SHARED,f,0);close(f);if(m==MAP_FAILED)return 0;off=m;}
  return *off;}
int clock_gettime(clockid_t c,struct timespec*t){int r=syscall(SYS_clock_gettime,c,t);if(!r&&(c==CLOCK_REALTIME||c==CLOCK_REALTIME_COARSE))t->tv_sec+=get();return r;}
time_t time(time_t*o){struct timespec t;clock_gettime(CLOCK_REALTIME,&t);if(o)*o=t.tv_sec;return t.tv_sec;}
int gettimeofday(struct timeval*v,void*z){struct timespec t;clock_gettime(CLOCK_REALTIME,&t);v->tv_sec=t.tv_sec;v->tv_usec=t.tv_nsec/1000;return 0;}

/* SPDX-License-Identifier: GPL-2.0-only */
/* Ordinary caller-owned array benchmark; no kernel/device state. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
#include <assert.h>
typedef uint64_t (*getfn)(const unsigned char*,uint64_t,uint64_t);
typedef uint64_t (*putfn)(unsigned char*,uint64_t,uint64_t,uint64_t);
static uint64_t now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t ref(const unsigned char *p){uint64_t x=0;for(int i=0;i<8;i++)x|=(uint64_t)p[i]<<(8*i);return x;}
int main(int argc,char **argv){assert(argc==4);void *h[2]={dlopen(argv[1],RTLD_NOW|RTLD_LOCAL),dlopen(argv[2],RTLD_NOW|RTLD_LOCAL)};assert(h[0]&&h[1]);getfn g[2];putfn p[2];for(int i=0;i<2;i++){g[i]=(getfn)dlsym(h[i],"native_linux_get_unaligned_le64_v1");p[i]=(putfn)dlsym(h[i],"native_linux_put_unaligned_le64_v1");assert(g[i]&&p[i]);}unsigned char in[65536],out[65536],expected[65536];for(unsigned i=0;i<sizeof(in);i++)in[i]=(i*131u+(i>>7)*17u)&255;unsigned start=atoi(argv[3])&1;uint64_t expected_sum=0;const unsigned rounds=12, n=65536;for(unsigned i=0;i<n;i++){unsigned off=(i*23u)%65529;expected_sum+=ref(in+off);}memset(expected,0x91,sizeof(expected));for(unsigned i=0;i<n;i++){unsigned off=(i*23u)%65529;uint64_t val=ref(in+off)^i;for(int j=0;j<8;j++)expected[off+j]=(val>>(8*j))&255;}for(unsigned r=0;r<rounds;r++){unsigned k=start^((r%4==1)||(r%4==2));uint64_t sum=0,t=now();for(unsigned i=0;i<n;i++){unsigned off=(i*23u)%65529;sum+=g[k](in,sizeof(in),off);}uint64_t readns=now()-t;assert(sum==expected_sum);memset(out,0x91,sizeof(out));t=now();for(unsigned i=0;i<n;i++){unsigned off=(i*23u)%65529;uint64_t val=ref(in+off)^i;assert(!p[k](out,sizeof(out),off,val));}uint64_t writens=now()-t;assert(!memcmp(out,expected,sizeof(out)));printf("%u %llu %llu %llu\n",k,(unsigned long long)readns,(unsigned long long)writens,(unsigned long long)sum);}return 0;}

// SPDX-License-Identifier: GPL-2.0-or-later
/* Fair ordinary user-space scalar/table costs, not actual RAID or device workload. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
typedef uint64_t (*mul_t)(uint64_t,uint64_t);
typedef uint64_t (*pow_t)(uint64_t,int64_t);
typedef uint64_t (*row_t)(void*,uint64_t,uint64_t,uint64_t);
struct api {void *module;mul_t mul;pow_t pow;row_t row;};
static const uint64_t FNV0=UINT64_C(1469598103934665603);
static uint64_t fnv(uint64_t h,unsigned char b){return (h^b)*UINT64_C(1099511628211);}
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(2);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static unsigned char *read_all(const char *name,size_t *n){
 FILE *f=fopen(name,"rb");if(!f||fseek(f,0,SEEK_END))exit(3);long v=ftell(f);if(v<0||fseek(f,0,SEEK_SET))exit(3);
 unsigned char *p=malloc((size_t)v);if(!p||fread(p,1,(size_t)v,f)!=(size_t)v||fclose(f))exit(3);*n=(size_t)v;return p;
}
static struct api get(const char *p){
 struct api a={0};a.module=dlopen(p,RTLD_NOW|RTLD_LOCAL);if(!a.module)exit(4);
 a.mul=(mul_t)dlsym(a.module,"native_linux_gfmul_supplied_v1");a.pow=(pow_t)dlsym(a.module,"native_linux_gfpow_supplied_v1");a.row=(row_t)dlsym(a.module,"native_linux_gf_table_row_supplied_v1");if(!a.mul||!a.pow||!a.row)exit(4);return a;
}
static int64_t signed32(const unsigned char *p){uint32_t v=(uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);return v<=UINT32_C(2147483647)?(int64_t)v:-1-(int64_t)(~v);}
static uint64_t exercise(struct api *a,int kind,const unsigned char *sc,size_t ns,const unsigned char *tb,size_t nt,uint64_t *calls){
 uint64_t checksum=FNV0;*calls=0;
 if(kind<2){
  if(ns%8)exit(5);for(size_t i=0;i<ns;i+=8){uint64_t v=kind==0?a->mul(sc[i],sc[i+1]):a->pow(sc[i],signed32(sc+i+2));if(v!=sc[i+6+kind])exit(6);
   checksum=fnv(checksum,(unsigned char)v);(*calls)++;}
 }else{
  size_t off=0;unsigned char buffer[288];
  for(uint64_t mode=0;mode<6;mode++){
   uint64_t count=mode<2?256:1,n=mode==1?32:256;
   for(uint64_t row=0;row<count;row++){
    if(off+n>nt)exit(7);
    memset(buffer,0xa5,sizeof(buffer));
    if(a->row(buffer+16,n,row,mode)!=n||memcmp(buffer+16,tb+off,n))exit(8);
    for(unsigned j=0;j<16;j++)if(buffer[j]!=0xa5||buffer[16+n+j]!=0xa5)exit(9);
    for(unsigned j=0;j<n;j++)checksum=fnv(checksum,buffer[16+j]);
    off+=n;(*calls)++;
   }
  }
  if(off!=nt)exit(10);
 }
 return checksum;
}
int main(int argc,char **argv){
 if(argc!=6)return 1;int reverse=atoi(argv[5]);if(reverse!=0&&reverse!=1)return 1;
 size_t ns,nt;unsigned char *sc=read_all(argv[3],&ns),*tb=read_all(argv[4],&nt);struct api a[2];
 if(reverse){a[1]=get(argv[2]);a[0]=get(argv[1]);}else{a[0]=get(argv[1]);a[1]=get(argv[2]);}
 unsigned pattern[4]={0,1,1,0};
 for(unsigned kind=0;kind<3;kind++){
  uint64_t c0,c1,ref0=exercise(&a[reverse],kind,sc,ns,tb,nt,&c0),ref1=exercise(&a[1-reverse],kind,sc,ns,tb,nt,&c1);
  if(ref0!=ref1||c0!=c1)return 11;
  for(unsigned block=0;block<4;block++)for(unsigned pos=0;pos<4;pos++){
   unsigned k=pattern[pos]^reverse;uint64_t c,begin=now(),h=exercise(&a[k],kind,sc,ns,tb,nt,&c),elapsed=now()-begin;
   if(h!=ref0||c!=c0||!elapsed)return 12;
   printf("{\"kind\":%u,\"block\":%u,\"position\":%u,\"side\":%u,\"elapsed_ns\":%llu,\"calls\":%llu,\"checksum\":\"%016llx\"}\n",kind,block,pos,k,(unsigned long long)elapsed,(unsigned long long)c,(unsigned long long)h);
  }
 }
 return 0;
}

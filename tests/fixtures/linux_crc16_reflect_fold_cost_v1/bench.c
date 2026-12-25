// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t (*crc7fn)(const void*,uint64_t,uint64_t);
static unsigned char *sent,*shadow;static size_t sz;
static uint32_t le32(const unsigned char*p){return p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(8);return 1000000000ull*t.tv_sec+t.tv_nsec;}
static uint64_t sweep(crc7fn f,unsigned reps,uint64_t*calls,uint64_t*bytes){
 uint64_t check=0;
 for(unsigned r=0;r<reps;r++){
  size_t pos=0;
  while(pos<sz){
   if(sz-pos<8)exit(9);uint32_t n=le32(sent+pos);unsigned seed=sent[pos+4]|(unsigned)sent[pos+5]<<8,want=sent[pos+6]|(unsigned)sent[pos+7]<<8;pos+=8;if(n>sz-pos)exit(9);
   if(f(sent+pos,n,seed)!=want||memcmp(sent+pos,shadow+pos,n))exit(10);
   check+=want;(*calls)++;(*bytes)+=n;pos+=n;
  }
 }
 return check;
}
static crc7fn openfn(const char*p,const char*n){void*h=dlopen(p,RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());exit(5);}crc7fn f=(crc7fn)dlsym(h,n);if(!f)exit(6);return f;}
int main(int argc,char**argv){
 if(argc!=8)return 2;FILE*f=fopen(argv[1],"rb");if(!f||fseek(f,0,SEEK_END))return 2;long n=ftell(f);if(n<0||fseek(f,0,SEEK_SET))return 2;sz=n;
 sent=malloc(sz);shadow=malloc(sz);if(!sent||!shadow||fread(sent,1,sz,f)!=sz)return 2;fclose(f);memcpy(shadow,sent,sz);
 crc7fn a=openfn(argv[2],argv[6]),b=openfn(argv[3],argv[7]);const char*order=argv[4];unsigned reps=atoi(argv[5]);if(!reps||(strcmp(order,"ABBA")&&strcmp(order,"BAAB")&&strcmp(order,"AB")))return 2;
 unsigned char in=0;unsigned invalid=0;
 for(unsigned j=0;j<2;j++){crc7fn g=j?b:a;if(g(&in,16385,0)!=(UINT64_C(1)<<63)||g(&in,1,65536)!=(UINT64_C(1)<<63)||g(NULL,0,65535)!=65535||in!=0)return 11;invalid+=2;}
 printf("{\"invalid_refusals\":%u,\"blocks\":[",invalid);
 for(unsigned j=0;j<strlen(order);j++){
  crc7fn g=order[j]=='A'?a:b;uint64_t calls=0,bytes=0,t0=ns(),check=sweep(g,reps,&calls,&bytes),elapsed=ns()-t0;
  printf("%s{\"arm\":\"%c\",\"calls\":%llu,\"bytes\":%llu,\"ns\":%llu,\"checksum\":%llu}",j?",":"",order[j],(unsigned long long)calls,(unsigned long long)bytes,(unsigned long long)elapsed,(unsigned long long)check);
 }
 puts("]}");free(sent);free(shadow);return 0;
}

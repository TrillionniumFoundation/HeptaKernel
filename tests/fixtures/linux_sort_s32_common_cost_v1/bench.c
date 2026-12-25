// SPDX-License-Identifier: GPL-2.0-only
// Ordinary anonymous signed32 values only; identical checked caller for each pinned arm.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t(*sortfn)(void*,uint64_t,uint64_t);
static uint32_t le32(const unsigned char*p){return p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(4);return (uint64_t)t.tv_sec*1000000000ull+t.tv_nsec;}
static sortfn open_arm(const char*p){void*h=dlopen(p,RTLD_NOW|RTLD_LOCAL);if(!h)exit(5);sortfn f=(sortfn)dlsym(h,"native_linux_sort_s32_values_v1");if(!f)exit(6);return f;}
static unsigned char *data;static size_t bytes;
static void sweep(sortfn f, char arm, int block){
 uint64_t calls[4]={0}, elems[4]={0}, timed[4]={0}, check=0;unsigned char own[32768+48];
 for(size_t pos=0;pos<bytes;){
  if(bytes-pos<12)exit(7);uint32_t n=le32(data+pos), extent=le32(data+pos+4),off=le32(data+pos+8);pos+=12;
  if(n>8192||extent>32768||off>7||extent<n*4||bytes-pos<2u*extent)exit(7);
  const unsigned char*in=data+pos,*want=in+extent;pos+=2u*extent;unsigned pre=16+off, total=pre+extent+16;
  memset(own,0xc1,pre);memcpy(own+pre,in,extent);memset(own+pre+extent,0xd2,16);
  uint64_t t=ns(),r=f(own+pre,extent,n),elapsed=ns()-t;
  if(r||memcmp(own+pre,want,extent))exit(8);for(unsigned k=0;k<pre;k++)if(own[k]!=0xc1)exit(9);for(unsigned k=pre+extent;k<total;k++)if(own[k]!=0xd2)exit(9);
  unsigned band=n<5?0:n<=128?1:n<=1000?2:3;calls[band]++;elems[band]+=n;timed[band]+=elapsed;
  for(unsigned i=0;i<extent;i++)check=(check^own[pre+i])*1099511628211ull;
 }
 printf("%s{\"arm\":\"%c\",\"checksum\":\"%016llx\",\"bands\":[",block?",":"",arm,(unsigned long long)check);
 for(unsigned i=0;i<4;i++)printf("%s{\"calls\":%llu,\"elements\":%llu,\"ns\":%llu}",i?",":"",(unsigned long long)calls[i],(unsigned long long)elems[i],(unsigned long long)timed[i]);printf("]}");
}
int main(int argc,char**argv){if(argc!=5)return 2;FILE*f=fopen(argv[1],"rb");if(!f||fseek(f,0,SEEK_END))return 2;long n=ftell(f);if(n<0||fseek(f,0,SEEK_SET))return 2;bytes=n;data=malloc(bytes?bytes:1);if(!data||fread(data,1,bytes,f)!=bytes)return 2;fclose(f);sortfn arms[]={open_arm(argv[2]),open_arm(argv[3])};if(strlen(argv[4])!=4)return 2;printf("{\"blocks\":[");for(int j=0;j<4;j++){char a=argv[4][j];if(a!='A'&&a!='B')return 2;sweep(arms[a-'A'],a,j);}puts("]}");free(data);return 0;}

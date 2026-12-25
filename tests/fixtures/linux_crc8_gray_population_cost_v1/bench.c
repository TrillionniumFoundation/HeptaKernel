// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t (*populate)(void*,uint64_t,uint64_t);
static unsigned char expected[2][256][256];
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(8);return 1000000000ull*t.tv_sec+t.tv_nsec;}
static populate get(void *h,const char*n){populate f=(populate)dlsym(h,n);if(!f)exit(6);return f;}
int main(int argc,char**argv){
 if(argc!=6)return 2;FILE*f=fopen(argv[1],"rb");if(!f||fread(expected,1,sizeof expected,f)!=sizeof expected||fgetc(f)!=EOF)return 2;fclose(f);
 populate fn[2][2];for(unsigned j=0;j<2;j++){void*h=dlopen(argv[2+j],RTLD_NOW|RTLD_LOCAL);if(!h)exit(5);fn[j][0]=get(h,"native_linux_crc8_populate_msb_supplied_v1");fn[j][1]=get(h,"native_linux_crc8_populate_lsb_supplied_v1");}
 const char*order=argv[4];unsigned reps=atoi(argv[5]);if(!reps||(strcmp(order,"ABBA")&&strcmp(order,"BAAB")))return 2;
 unsigned bad=0;unsigned char out[288];const unsigned wrong[][2]={{255,0},{257,0},{256,256},{0,0}};
 for(unsigned a=0;a<2;a++)for(unsigned q=0;q<2;q++)for(unsigned k=0;k<4;k++){
  memset(out,0xa5,288);if(fn[a][q](out+16,wrong[k][0],wrong[k][1])!=(UINT64_C(1)<<63))return 9;for(unsigned j=0;j<288;j++)if(out[j]!=0xa5)return 9;bad++;
 }
 printf("{\"invalid_refusals\":%u,\"blocks\":[",bad);
 unsigned first=1;
 for(unsigned k=0;k<strlen(order);k++)for(unsigned q=0;q<2;q++){
  unsigned a=order[k]=='A'?0:1;uint64_t calls=0,t0=ns(),sum=0;
  for(unsigned r=0;r<reps;r++)for(unsigned p=0;p<256;p++){
   memset(out,0xa5,288);if(fn[a][q](out+16,256,p)!=0||memcmp(out+16,expected[q][p],256))return 3;
   for(unsigned i=0;i<16;i++)if(out[i]!=0xa5||out[272+i]!=0xa5)return 4;
   sum+=out[271];calls++;
  }
  uint64_t elapsed=ns()-t0;
  printf("%s{\"arm\":\"%c\",\"block\":%u,\"mode\":%u,\"calls\":%llu,\"ns\":%llu,\"checksum\":%llu}",first?"":",",order[k],k,q,(unsigned long long)calls,(unsigned long long)elapsed,(unsigned long long)sum);first=0;
 }
 puts("]}");return 0;
}

// SPDX-License-Identifier: GPL-2.0-only
// Anonymous fixed supplied value arrays; check original cursor/output; HIA scratch separately.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t(*fn)(const void*,uint64_t,void*,uint64_t,void*,uint64_t);
static unsigned char*data;static size_t nr;
static uint64_t le64(const unsigned char*p){uint64_t x=0;for(unsigned i=0;i<8;i++)x|=(uint64_t)p[i]<<(8*i);return x;}
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(2);return (uint64_t)t.tv_sec*1000000000ull+t.tv_nsec;}
static fn open_arm(const char*p){void*h=dlopen(p,RTLD_NOW|RTLD_LOCAL);if(!h)exit(3);fn f=(fn)dlsym(h,"native_linux_842_literal_data_supplied_v1");if(!f)exit(3);return f;}
static uint64_t exercise(fn f,int is_c){uint64_t h=1469598103934665603ull;for(size_t i=0;i<nr;i++){const unsigned char*r=data+i*52;unsigned char in[48],out[40],scratch[40];memset(in,0x73,16);memcpy(in+16,r+4,16);memset(in+32,0x8c,16);memset(out,0xc1,16);memcpy(out+16,r+20,8);memset(out+24,0x9d,16);memset(scratch,0xb1,16);memcpy(scratch+16,r,4);memset(scratch+20,0,4);memset(scratch+24,0xe7,16);
 uint64_t value=f(in+16,16,out+16,8,scratch+16,8);if(value!=le64(r+28)||memcmp(out+16,r+36,8)||memcmp(in+16,r+4,16))exit(5);if(is_c){if(memcmp(scratch+16,r,4)||memcmp(scratch+20,"\0\0\0\0",4))exit(5);}else if(memcmp(scratch+16,r+44,8))exit(5);for(unsigned j=0;j<16;j++)if(in[j]!=0x73||in[j+32]!=0x8c||out[j]!=0xc1||out[j+24]!=0x9d||scratch[j]!=0xb1||scratch[j+24]!=0xe7)exit(5);h=(h^value)*1099511628211ull;for(unsigned j=0;j<8;j++)h=(h^out[16+j])*1099511628211ull;}return h;}
int main(int argc,char**argv){if(argc!=7||strlen(argv[4])!=4)return 2;FILE*f=fopen(argv[1],"rb");if(!f||fseek(f,0,SEEK_END))return 2;long n=ftell(f);if(n<=0||n%52||fseek(f,0,SEEK_SET))return 2;nr=n/52;data=malloc(n);if(!data||fread(data,1,n,f)!=(size_t)n)return 2;fclose(f);fn arms[]={open_arm(argv[2]),open_arm(argv[3])};int ic[]={atoi(argv[5]),atoi(argv[6])};uint64_t x=exercise(arms[0],ic[0]),y=exercise(arms[1],ic[1]);if(x!=y)return 6;for(int i=0;i<4;i++){char a=argv[4][i];if(a!='A'&&a!='B')return 2;uint64_t t=ns(),h=exercise(arms[a-'A'],ic[a-'A']),dt=ns()-t;if(h!=x||!dt)return 6;printf("{\"arm\":\"%c\",\"ns\":%llu,\"calls\":%zu,\"checksum\":\"%016llx\"}\n",a,(unsigned long long)dt,nr,(unsigned long long)h);}free(data);return 0;}

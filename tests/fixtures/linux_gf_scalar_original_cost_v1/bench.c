// SPDX-License-Identifier: GPL-2.0-or-later
// Only deterministic anonymous scalar rows; every value checked.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
typedef uint64_t(*mul_t)(uint64_t,uint64_t);typedef uint64_t(*pow_t)(uint64_t,int64_t);
struct api{mul_t mul;pow_t power;};
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(2);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static struct api open_arm(const char*p){void*h=dlopen(p,RTLD_NOW|RTLD_LOCAL);if(!h)exit(3);struct api a={(mul_t)dlsym(h,"native_linux_gfmul_supplied_v1"),(pow_t)dlsym(h,"native_linux_gfpow_supplied_v1")};if(!a.mul||!a.power)exit(3);return a;}
static int64_t s32(const unsigned char*p){uint32_t v=(uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);return v<=UINT32_C(2147483647)?(int64_t)v:-1-(int64_t)(~v);}
static unsigned char*rows;static size_t bytes;
static uint64_t sweep(struct api a,int op){uint64_t h=1469598103934665603ull;for(size_t i=0;i<bytes;i+=8){uint64_t v=op?a.power(rows[i],s32(rows+i+2)):a.mul(rows[i],rows[i+1]);if(v!=rows[i+6+op])exit(5);h=(h^(unsigned char)v)*1099511628211ull;}return h;}
int main(int argc,char**argv){if(argc!=5||strlen(argv[4])!=4)return 2;FILE*f=fopen(argv[1],"rb");if(!f||fseek(f,0,SEEK_END))return 2;long n=ftell(f);if(n<=0||n%8||fseek(f,0,SEEK_SET))return 2;bytes=n;rows=malloc(bytes);if(!rows||fread(rows,1,bytes,f)!=bytes)return 2;fclose(f);struct api a[]={open_arm(argv[2]),open_arm(argv[3])};for(unsigned op=0;op<2;op++){uint64_t x=sweep(a[0],op),y=sweep(a[1],op);if(x!=y)return 6;for(int j=0;j<4;j++){char arm=argv[4][j];if(arm!='A'&&arm!='B')return 2;uint64_t t=now(),h=sweep(a[arm-'A'],op),dt=now()-t;if(h!=x||!dt)return 6;printf("{\"op\":%u,\"arm\":\"%c\",\"ns\":%llu,\"calls\":%zu,\"checksum\":\"%016llx\"}\n",op,arm,(unsigned long long)dt,bytes/8,(unsigned long long)h);}}free(rows);return 0;}

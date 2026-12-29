/* Host-only copied scalar benchmark, identical indirect call for both providers. */
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
typedef uint32_t (*scalar)(uint32_t,uint8_t);
#ifdef CRC_BE
#define CRC_NAME "native_linux_crc32_be_byte_value_v1"
#else
#define CRC_NAME "native_linux_crc32c_byte_value_v1"
#endif

enum {N=32768, REP=2, ROUNDS=6};
static uint32_t seeds[N];static uint8_t octets[N];
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))exit(9);return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
static uint32_t next(uint32_t x){x^=x<<13;x^=x>>17;x^=x<<5;return x;}
static uint32_t model(uint32_t v,uint8_t b){
#ifdef CRC_BE
 v^=(uint32_t)b<<24;for(unsigned i=0;i<8;i++)v=(v<<1)^((v>>31)?UINT32_C(0x04c11db7):0);
#else
 v^=b;for(unsigned i=0;i<8;i++)v=(v>>1)^((v&1)?UINT32_C(0x82f63b78):0);
#endif
 return v;}
static uint64_t measure(scalar fn){uint64_t s=0;for(unsigned j=0;j<REP;j++)for(unsigned i=0;i<N;i++)s+=fn(seeds[i],octets[i]);return s;}
int main(int argc,char **argv){
 if(argc!=4)return 1;scalar fn[2];void *h[2];for(unsigned i=0;i<2;i++){h[i]=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);if(!h[i])return 2;*(void **)(&fn[i])=dlsym(h[i],CRC_NAME);if(!fn[i])return 3;}
 uint32_t x=UINT32_C(0x12345678);uint64_t want=0;
 for(unsigned i=0;i<N;i++){x=next(x);seeds[i]=x;x=next(x);octets[i]=(uint8_t)x;want+=model(seeds[i],octets[i]);}want*=REP;
 if(measure(fn[0])!=want||measure(fn[1])!=want)return 4;
 unsigned flip=(unsigned)atoi(argv[3]);if(flip>1)return 5;
 for(unsigned r=0;r<ROUNDS;r++){unsigned order[4]={flip,1-flip,1-flip,flip};for(unsigned i=0;i<4;i++){unsigned id=order[i];uint64_t start=now(),observed=measure(fn[id]),elapsed=now()-start;if(observed!=want||!elapsed)return 6;printf("%u %u %u %llu %llu\n",r,i,id,(unsigned long long)elapsed,(unsigned long long)observed);}}
 return 0;
}

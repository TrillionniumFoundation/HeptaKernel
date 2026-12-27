#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#define N 1297
typedef uint64_t (*fn)(const void*,uint64_t,uint64_t);
static unsigned char data[N][16384];
static uint32_t lengths[N],seeds[N];
int main(int argc,char **argv){
 if(argc!=2)return 2;
 void *h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
 if(!h)return 3;
 fn f=(fn)dlsym(h,"native_linux_crc_t10dif_supplied_values_v1");if(!f)return 4;
 for(int i=0;i<N;i++){if(fread(&lengths[i],4,1,stdin)!=1||fread(&seeds[i],4,1,stdin)!=1||lengths[i]>16384||fread(data[i],1,lengths[i],stdin)!=lengths[i])return 5;}
 uint64_t sum=0,bytes=0;struct timespec a,b;
 for(int i=0;i<N;i++)sum+=f(data[i],lengths[i],seeds[i]);
 uint64_t warm=sum;sum=0;
 clock_gettime(CLOCK_MONOTONIC,&a);
 for(int r=0;r<8;r++)for(int i=0;i<N;i++){sum+=f(data[i],lengths[i],seeds[i]);bytes+=lengths[i];}
 clock_gettime(CLOCK_MONOTONIC,&b);
 if(sum!=warm*8)return 6;
 printf("%llu %llu %llu\n",(unsigned long long)sum,(unsigned long long)bytes,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));return 0;
}

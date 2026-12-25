/* SPDX-License-Identifier: GPL-2.0-only */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t (*unary)(uint64_t);
typedef uint64_t (*binary)(uint64_t,uint64_t);
struct row{uint64_t mode,w,n,want;};
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))abort();return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static unsigned group(struct row r){if(!r.mode)return 0;if((uint32_t)r.n<8)return 1;return r.want<64?2:3;}
static uint64_t measured(unary a,binary b,const struct row *v,size_t p,unsigned rep,unsigned m){uint64_t s=0;if(m){for(unsigned u=0;u<rep;u++)for(size_t i=0;i<p;i++)s+=b(v[i].w,v[i].n);}else{for(unsigned u=0;u<rep;u++)for(size_t i=0;i<p;i++)s+=a(v[i].w);}return s;}
int main(int argc,char**argv){
 if(argc!=8)return 2;
 unary a[5];binary b[5];void *h[5];
 for(unsigned k=0;k<5;k++){h[k]=dlopen(argv[k+1],RTLD_NOW|RTLD_LOCAL);if(!h[k])return 3;*(void **)(&a[k])=dlsym(h[k],k==4?"parity_value":"native_linux_parity8_value_v1");*(void **)(&b[k])=dlsym(h[k],k==4?"fns_value":"native_linux_fns64_value_v1");if(!a[k]||!b[k])return 4;}
 FILE *in=fopen(argv[6],"rb");struct row *r=malloc(126656*sizeof(*r));if(!in||!r||fread(r,sizeof(*r),126656,in)!=126656||fgetc(in)!=EOF)return 5;fclose(in);
 size_t sizes[4]={0};for(size_t i=0;i<126656;i++){if(r[i].mode>1)return 6;sizes[group(r[i])]++;for(unsigned k=0;k<5;k++)if((r[i].mode?b[k](r[i].w,r[i].n):a[k](r[i].w))!=r[i].want)return 7;}
 if(sizes[0]!=8256||sizes[1]!=40200||sizes[2]!=18836||sizes[3]!=59364)return 8;
 unsigned flip=(unsigned)strtoul(argv[7],0,10);if(flip>1)return 9;
 const unsigned order[5]={0,1,4,2,3};
 for(unsigned m=0;m<4;m++){struct row *v=malloc(sizes[m]*sizeof(*v));if(!v)return 10;size_t p=0;uint64_t want=0;for(size_t i=0;i<126656;i++)if(group(r[i])==m){v[p++]=r[i];want+=r[i].want;}if(p!=sizes[m])return 11;unsigned rep=(unsigned)((65536+p-1)/p);want*=rep;
 for(unsigned k=0;k<5;k++)if(measured(a[k],b[k],v,p,rep,m)!=want)return 12;
 for(unsigned round=0;round<5;round++)for(unsigned slot=0;slot<5;slot++){
  unsigned k=(order[flip?4-slot:slot]+(flip?4-round:round)+m)%5;
  uint64_t start=ns(),sum=measured(a[k],b[k],v,p,rep,m),elapsed=ns()-start;
  if(sum!=want||!elapsed)return 13;
  printf("%u %u %u %u %zu %u %llu %llu\n",m,round,slot,k,p,rep,(unsigned long long)elapsed,(unsigned long long)sum);
 }
 free(v);}
 free(r);for(unsigned k=0;k<5;k++)dlclose(h[k]);return 0;
}

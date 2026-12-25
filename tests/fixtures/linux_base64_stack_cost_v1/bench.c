// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t(*f64)(void*,uint64_t,const void*,uint64_t,uint64_t,uint64_t);
struct arm {f64 encode,decode;};
static unsigned char input[65536],encoded[262144],out[262144+32],want[262144],long_input[262144];
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(3);return (uint64_t)t.tv_sec*1000000000ull+t.tv_nsec;}
static struct arm open_arm(const char*p){void*h=dlopen(p,RTLD_NOW|RTLD_LOCAL);if(!h)exit(4);struct arm a={(f64)dlsym(h,"native_linux_base64_encode_v1"),(f64)dlsym(h,"native_linux_base64_decode_v1")};if(!a.encode||!a.decode)exit(4);return a;}
static void guards(uint64_t cap){for(unsigned i=0;i<16;i++)if(out[i]!=0xa5||out[16+cap+i]!=0xa5)exit(5);}
static void bench_call(f64 f,const void*src,uint64_t n,uint64_t cap,uint64_t pad,uint64_t mode,uint64_t expect,unsigned reps,uint64_t*elapsed,uint64_t*call,uint64_t*bytes){
 for(unsigned i=0;i<reps;i++){
  memset(out,0xa5,16+cap+16);uint64_t t=ns(),r=f(out+16,cap,src,n,pad,mode);*elapsed+=ns()-t;
  if(r!=expect||memcmp(out+16,want,cap))exit(6);guards(cap);(*call)++;*bytes+=n;
 }
}
static void sweep(struct arm a,struct arm c,char label,int block){
 static const unsigned sz[]={0,1,2,3,64,1024,65534,65535,65536};static const unsigned reps[]={32,32,32,32,256,128,4,4,4};
 uint64_t ticks[2][4]={{0}},calls[2][4]={{0}},bytes[2][4]={{0}};
 for(unsigned j=0;j<9;j++)for(unsigned v=0;v<3;v++)for(unsigned pad=0;pad<2;pad++){
  uint64_t n=sz[j],en=(n/3)*4+(n%3?(pad?4:n%3+1):0),ecap=en+8,dcap=n+8;unsigned band=n<4?0:n<=64?1:n<=1024?2:3;
  memset(encoded,0xa5,ecap);if(c.encode(encoded,ecap,input,n,pad,v)!=en)exit(7);memcpy(want,encoded,ecap);
  bench_call(a.encode,input,n,ecap,pad,v,en,reps[j],&ticks[0][band],&calls[0][band],&bytes[0][band]);
  memset(want,0xa5,dcap);if(c.decode(want,dcap,encoded,en,pad,v)!=n||memcmp(want,input,n))exit(7);
  bench_call(a.decode,encoded,en,dcap,pad,v,n,reps[j],&ticks[1][band],&calls[1][band],&bytes[1][band]);
 }
 memset(want,0,196608);for(unsigned v=0;v<3;v++)for(unsigned pad=0;pad<2;pad++){if(c.decode(want,196608,long_input,262144,pad,v)!=196608)exit(7);bench_call(a.decode,long_input,262144,196608,pad,v,196608,2,&ticks[1][3],&calls[1][3],&bytes[1][3]);}
 printf("%s{\"arm\":\"%c\",\"rows\":[",block?",":"",label);for(unsigned op=0;op<2;op++)for(unsigned b=0;b<4;b++)printf("%s{\"op\":\"%c\",\"band\":%u,\"ns\":%llu,\"calls\":%llu,\"bytes\":%llu}",op||b?",":"",op?'D':'E',b,(unsigned long long)ticks[op][b],(unsigned long long)calls[op][b],(unsigned long long)bytes[op][b]);puts("]}");
}
int main(int argc,char**argv){if(argc!=5||strlen(argv[4])!=4)return 2;for(unsigned i=0;i<65536;i++)input[i]=(unsigned char)(i*53+9);memset(long_input,'A',sizeof(long_input));struct arm arms[]={open_arm(argv[1]),open_arm(argv[2])},c=open_arm(argv[3]);printf("{\"blocks\":[");for(int j=0;j<4;j++){char a=argv[4][j];if(a!='A'&&a!='B')return 2;sweep(arms[a-'A'],c,a,j);}puts("]}");return 0;}

// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t(*fn)(const void*,uint64_t,const void*,uint64_t,uint64_t,uint64_t);
struct row{unsigned n,first,off,off2;unsigned char a[4140],b[4140];};
static struct row*rows;static size_t nr;
static uint32_t le32(const unsigned char*p){return p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(3);return (uint64_t)t.tv_sec*1000000000ull+t.tv_nsec;}
static fn open_arm(const char*p){void*h=dlopen(p,RTLD_NOW|RTLD_LOCAL);if(!h)exit(4);fn f=(fn)dlsym(h,"native_linux_lz4_count_supplied_values_v1");if(!f)exit(4);return f;}
static uint64_t sweep(fn f,unsigned profile,uint64_t*bytes,uint64_t*callns){*callns=0;uint64_t h=1469598103934665603ull;*bytes=0;for(size_t i=0;i<nr;i++){struct row*r=rows+i;const unsigned char*x=r->a+16+r->off,*y=r->b+16+r->off2;uint64_t t0=ns(),v=f(x,r->n,y,r->n,r->n,profile);*callns+=ns()-t0;if(v!=r->first)exit(5);h=(h^v)*1099511628211ull;*bytes+=r->n;for(unsigned j=0;j<16+r->off;j++)if(r->a[j]!=0xa5)exit(6);for(unsigned j=16+r->off+r->n;j<sizeof(r->a);j++)if(r->a[j]!=0xa5)exit(6);for(unsigned j=0;j<16+r->off2;j++)if(r->b[j]!=0x73)exit(6);for(unsigned j=16+r->off2+r->n;j<sizeof(r->b);j++)if(r->b[j]!=0x73)exit(6);for(unsigned j=0;j<r->n;j++)if((x[j]^y[j])!=(j==r->first?1:0))exit(6);}return h;}
int main(int argc,char**argv){if(argc!=6||strlen(argv[4])!=4)return 2;int profile=atoi(argv[5]);if(profile<0||profile>4)return 2;FILE*f=fopen(argv[1],"rb");if(!f||fseek(f,0,SEEK_END))return 2;long n=ftell(f);if(n<=0||n%18||fseek(f,0,SEEK_SET))return 2;nr=n/18;rows=calloc(nr,sizeof(*rows));if(!rows)return 2;unsigned char p[18];for(size_t i=0;i<nr;i++){if(fread(p,1,18,f)!=18)return 2;struct row*r=rows+i;r->n=le32(p);r->first=le32(p+4);r->off=p[12];r->off2=p[13];uint32_t seed=le32(p+8);if(r->n>4096||r->first>r->n||r->off>7||r->off2>7||le32(p+14)!=r->first)return 2;memset(r->a,0xa5,sizeof(r->a));memset(r->b,0x73,sizeof(r->b));unsigned char*x=r->a+16+r->off,*y=r->b+16+r->off2;for(unsigned j=0;j<r->n;j++)x[j]=y[j]=(unsigned char)(seed+j*53+(j>>2)*17);if(r->first<r->n)y[r->first]^=1;}fclose(f);fn arms[]={open_arm(argv[2]),open_arm(argv[3])};unsigned start=profile==4?0:profile,end=profile==4?4:profile+1;for(unsigned p0=start;p0<end;p0++){uint64_t b0,b1,c0,c1,h0=sweep(arms[0],p0,&b0,&c0),h1=sweep(arms[1],p0,&b1,&c1);if(h0!=h1||b0!=b1)return 5;for(int i=0;i<4;i++){char arm=argv[4][i];if(arm!='A'&&arm!='B')return 2;uint64_t b,cn,t=ns(),h=sweep(arms[arm-'A'],p0,&b,&cn),dt=ns()-t;if(h!=h0||b!=b0||!dt)return 5;printf("{\"profile\":%u,\"arm\":\"%c\",\"ns\":%llu,\"call_ns\":%llu,\"calls\":%zu,\"bytes\":%llu,\"checksum\":\"%016llx\"}\n",p0,arm,(unsigned long long)dt,(unsigned long long)cn,nr,(unsigned long long)b,(unsigned long long)h);}}free(rows);return 0;}

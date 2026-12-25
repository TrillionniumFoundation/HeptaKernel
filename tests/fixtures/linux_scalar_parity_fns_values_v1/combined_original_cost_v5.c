/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <dlfcn.h>
#include <inttypes.h>
typedef uint64_t (*unary)(uint64_t);
typedef uint64_t (*binary)(uint64_t,uint64_t);
struct row{uint64_t mode,w,n,want;};
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))abort();return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static unsigned group(struct row r){if(!r.mode)return 0;if((uint32_t)r.n<8)return 1;return r.want<64?2:3;}
int main(int argc,char**argv){
 if(argc!=7)return 2;
 unary a[4];binary b[4];void *h[4];static const char *tags[]={"old","rank_v4","combined","original_C"};
 for(int i=0;i<4;i++){h[i]=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);if(!h[i])abort();a[i]=(unary)dlsym(h[i],i==3?"parity_value":"native_linux_parity8_value_v1");b[i]=(binary)dlsym(h[i],i==3?"fns_value":"native_linux_fns64_value_v1");if(!a[i]||!b[i])abort();}
 FILE *in=fopen(argv[5],"rb");struct row *r=malloc(126656*sizeof(*r));if(!in||!r||fread(r,sizeof(*r),126656,in)!=126656||fgetc(in)!=EOF)abort();fclose(in);
 size_t sizes[4]={0};for(size_t i=0;i<126656;i++){if(r[i].mode>1)abort();sizes[group(r[i])]++;for(int k=0;k<4;k++)if((r[i].mode?b[k](r[i].w,r[i].n):a[k](r[i].w))!=r[i].want)abort();}
 if(sizes[0]!=8256||sizes[1]!=40200||sizes[2]!=18836||sizes[3]!=59364)abort();
 unsigned flip=(unsigned)strtoul(argv[6],0,10);if(flip>3)abort();
 for(unsigned m=0;m<4;m++){struct row *v=malloc(sizes[m]*sizeof(*v));if(!v)abort();size_t p=0;for(size_t i=0;i<126656;i++)if(group(r[i])==m)v[p++]=r[i];if(p!=sizes[m])abort();unsigned rep=m?16:256;uint64_t sums[4]={0};
 for(unsigned slot=0;slot<4;slot++){unsigned k=(slot+m+flip)%4;uint64_t sum=0,start=ns();if(m){binary f=b[k];for(unsigned u=0;u<rep;u++)for(size_t i=0;i<p;i++)sum+=f(v[i].w,v[i].n);}else{unary f=a[k];for(unsigned u=0;u<rep;u++)for(size_t i=0;i<p;i++)sum+=f(v[i].w);}uint64_t end=ns();sums[k]=sum;printf("%u %s %zu %"PRIu64" %"PRIu64"\n",m,tags[k],p*rep,end-start,sum);}
 for(unsigned k=1;k<4;k++)if(sums[k]!=sums[0])abort();
 free(v);}
 free(r);for(unsigned k=0;k<4;k++)dlclose(h[k]);return 0;
}

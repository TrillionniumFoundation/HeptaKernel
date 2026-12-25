// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef uint64_t (*f3)(uint64_t,uint64_t,uint64_t);
typedef uint64_t (*f2)(uint64_t,uint64_t);
struct row{uint64_t op,mask,word,want;};
static uint64_t stamp(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
int main(int argc,char**argv){assert(argc==7);size_t counts[2]={(size_t)strtoull(argv[5],0,10),(size_t)strtoull(argv[6],0,10)},total=counts[0]+counts[1];assert(counts[0]&&counts[1]);struct row*r=malloc(total*sizeof(*r));assert(r&&fread(r,sizeof(*r),total,stdin)==total&&getchar()==EOF);for(size_t i=0;i<total;i++)assert(r[i].op==(i<counts[0]?0U:1U)&&r[i].mask);
 const char*n[2]={"native_linux_dynamic_field_prep_value_v1","native_linux_dynamic_field_get_value_v1"};const char*cn[2]={"prep_value","get_value"};void*h[4];f3 f[3][2];f2 c[2];for(int k=0;k<4;k++){h[k]=dlopen(argv[k+1],RTLD_NOW|RTLD_LOCAL);assert(h[k]);for(int m=0;m<2;m++){void*p=dlsym(h[k],k==3?cn[m]:n[m]);assert(p);if(k==3)memcpy(&c[m],&p,sizeof(f2));else memcpy(&f[k][m],&p,sizeof(f3));}}
 unsigned perm[24][4],nperm=0;for(unsigned a=0;a<4;a++)for(unsigned b=0;b<4;b++)for(unsigned c0=0;c0<4;c0++)for(unsigned d=0;d<4;d++)if(a!=b&&a!=c0&&a!=d&&b!=c0&&b!=d&&c0!=d){perm[nperm][0]=a;perm[nperm][1]=b;perm[nperm][2]=c0;perm[nperm++][3]=d;}assert(nperm==24);uint64_t pre=0;
 for(int m=0;m<2;m++){size_t start=m?counts[0]:0;for(int k=0;k<4;k++)for(size_t i=start;i<start+counts[m];i++){uint64_t v=k==3?c[m](r[i].mask,r[i].word):f[k][m](r[i].mask,r[i].word,1);assert(v==r[i].want);pre++;}}
 printf("{\"precheck_calls\":%" PRIu64 ",\"samples\":[",pre);unsigned first=1;
 for(unsigned block=0;block<24;block++)for(unsigned z=0;z<2;z++){unsigned m=(z+block)%2;size_t start=m?counts[0]:0;for(unsigned slot=0;slot<4;slot++){unsigned k=perm[(block+m)%24][slot];uint64_t sum=0,t=stamp();
   if(k==3){f2 g=c[m];for(unsigned rep=0;rep<2;rep++)for(size_t i=start;i<start+counts[m];i++){uint64_t v=g(r[i].mask,r[i].word);assert(v==r[i].want);sum+=v;}}
   else{f3 g=f[k][m];for(unsigned rep=0;rep<2;rep++)for(size_t i=start;i<start+counts[m];i++){uint64_t v=g(r[i].mask,r[i].word,1);assert(v==r[i].want);sum+=v;}}
   uint64_t dt=stamp()-t;printf("%s{\"block\":%u,\"mode\":%u,\"arm\":%u,\"slot\":%u,\"calls\":%zu,\"ns\":%" PRIu64 ",\"checksum\":%" PRIu64 "}",first?"":",",block,m,k,slot,counts[m]*2,dt,sum);first=0;}}
 puts("]}");for(int k=0;k<4;k++)dlclose(h[k]);free(r);return 0;
}

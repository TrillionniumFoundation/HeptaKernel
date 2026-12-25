/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef uint64_t(*hfn)(const void*,uint64_t,const void*,uint64_t);
typedef uint64_t(*cfn)(const char*,const char*);
struct row{uint64_t nt,np,a,b;unsigned char*t,*p;};
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static int group(struct row*r){if(r->a==(UINT64_C(1)<<63))return 2;return r->np<=16?0:1;}
static uint64_t sweep(void *f,void*g,int orig,struct row*r,size_t n,int subgroup,unsigned reps){
 uint64_t sum=0;for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++){if(group(r+i)!=subgroup)continue;uint64_t a,b;
 if(orig){a=((cfn)f)((char*)r[i].t,(char*)r[i].p);b=((cfn)g)((char*)r[i].t,(char*)r[i].p);}
 else{a=((hfn)f)(r[i].t,r[i].nt,r[i].p,r[i].np);b=((hfn)g)(r[i].t,r[i].nt,r[i].p,r[i].np);}
 assert(a==r[i].a&&b==r[i].b);sum+=a+b+1;}return sum;
}
int main(int argc,char**argv){assert(argc==7);const unsigned n=atoi(argv[3]),grp=atoi(argv[4]),reps=atoi(argv[5]),orig=atoi(argv[6]);assert(grp<3&&reps>0&&!(grp==2&&orig));FILE*f=fopen(argv[2],"rb");assert(f);struct row*r=calloc(n,sizeof(*r));assert(r);
 unsigned count=0;uint64_t bytes=0;
 for(unsigned i=0;i<n;i++){assert(fread(r+i,32,1,f)==1);r[i].t=malloc(r[i].nt+1);r[i].p=malloc(r[i].np+1);assert(r[i].t&&r[i].p&&fread(r[i].t,1,r[i].nt,f)==r[i].nt&&fread(r[i].p,1,r[i].np,f)==r[i].np);r[i].t[r[i].nt]=0xa5;r[i].p[r[i].np]=0xa5;if(group(r+i)==(int)grp){count++;bytes+=r[i].nt+r[i].np;}}
 assert(fgetc(f)==EOF&&!fclose(f));void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);void*a=dlsym(l,orig?"ref_has":"native_linux_str_has_prefix_v1"),*b=dlsym(l,orig?"ref_starts":"native_linux_strstarts_v1");assert(a&&b);
 uint64_t check=sweep(a,b,orig,r,n,grp,1),start=ns(),actual=sweep(a,b,orig,r,n,grp,reps),end=ns();assert(check*reps==actual&&sweep(a,b,orig,r,n,grp,1)==check&&end>start);
 printf("{\"ns\":%llu,\"checked_calls\":%u,\"prepost_calls\":%u,\"supplied_bytes\":%llu,\"checksum\":%llu}\n",(unsigned long long)(end-start),2*count*reps,4*count,(unsigned long long)(2*bytes*reps),(unsigned long long)actual);
 for(unsigned i=0;i<n;i++){free(r[i].t);free(r[i].p);}free(r);assert(!dlclose(l));return 0;}

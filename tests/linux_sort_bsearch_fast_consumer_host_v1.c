/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only fixed copied uint64 arrays; no kernel, resource or device access. */
#define _GNU_SOURCE
#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <dlfcn.h>
#include <time.h>
#define ROWS 64u
#define N 64u
#define MASK UINT64_MAX
typedef uint64_t (*sortfn)(void *,size_t,uint64_t);
typedef uint64_t (*findfn)(void *,size_t,uint64_t,uint64_t);
struct profile {sortfn sort[2];findfn search[2],pair[2];};
struct sample {uint64_t raw[N],ordered[N],key,hit;unsigned sign;};
static struct sample rows[ROWS];static uint64_t rng=0x7c29d9f65ULL;
static uint64_t next(void){rng+=0x9e3779b97f4a7c15ULL;uint64_t z=rng;z=(z^(z>>30))*0xbf58476d1ce4e5b9ULL;z=(z^(z>>27))*0x94d049bb133111ebULL;return z^(z>>31);}
static int cmp_u(const void*a,const void*b){uint64_t x,y;memcpy(&x,a,8);memcpy(&y,b,8);return (x>y)-(x<y);}
static int cmp_s(const void*a,const void*b){uint64_t x,y;memcpy(&x,a,8);memcpy(&y,b,8);x^=1ULL<<63;y^=1ULL<<63;return (x>y)-(x<y);}
static uint64_t find(const struct sample *r){size_t lo=0,hi=N;while(lo<hi){size_t m=(lo+hi)/2;uint64_t v=r->ordered[m],k=r->key;if(r->sign){v^=1ULL<<63;k^=1ULL<<63;}if(v==k)return 8*m;if(v<k)lo=m+1;else hi=m;}return MASK;}
static void generate(void){
    for(unsigned i=0;i<ROWS;i++){
        struct sample*r=rows+i;r->sign=i&1;
        for(unsigned j=0;j<N;j++)r->raw[j]=i%2?next():((j%3)?next()%16:(1ULL<<63)+(next()%16));
        if(i%7==0)r->raw[0]=MASK;
        r->key=i%3? r->raw[i%N]:next();memcpy(r->ordered,r->raw,sizeof(r->raw));qsort(r->ordered,N,8,r->sign?cmp_s:cmp_u);r->hit=find(r);
    }
}
static struct profile load(const char *name){
    void*h=dlopen(name,RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());exit(2);}struct profile p;
    p.sort[0]=(sortfn)dlsym(h,"native_linux_sort_u64_v1");p.sort[1]=(sortfn)dlsym(h,"native_linux_sort_s64_v1");
    p.search[0]=(findfn)dlsym(h,"native_linux_bsearch_u64_v1");p.search[1]=(findfn)dlsym(h,"native_linux_bsearch_s64_v1");
    p.pair[0]=(findfn)dlsym(h,"native_linux_sort_bsearch_u64_v1");p.pair[1]=(findfn)dlsym(h,"native_linux_sort_bsearch_s64_v1");
    for(unsigned i=0;i<2;i++){assert(p.sort[i]&&p.search[i]&&p.pair[i]);}return p;
}
static void preflight(struct profile p){
    for(unsigned i=0;i<ROWS;i++){
        const struct sample*r=rows+i;uint8_t buf[N*8+16],before[N*8+16];unsigned pad=1+i%8;unsigned s=r->sign;
        for(unsigned op=0;op<3;op++){
            memset(buf,0x91,sizeof(buf));memcpy(buf+pad,op==1?r->ordered:r->raw,N*8);memcpy(before,buf,sizeof(buf));
            uint64_t got=op==0?p.sort[s](buf+pad,N*8,N):op==1?p.search[s](buf+pad,N*8,N,r->key):p.pair[s](buf+pad,N*8,N,r->key);
            assert(got==(op==0?0:r->hit));assert(!memcmp(buf+pad,r->ordered,N*8));assert(!memcmp(buf,before,pad));assert(!memcmp(buf+pad+N*8,before+pad+N*8,sizeof(buf)-pad-N*8));
        }
    }
}
static uint64_t now_ns(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;}
static uint64_t measure(struct profile p,unsigned op,uint64_t*ns){
    unsigned passes=op==1?64:4;uint64_t digest=0xcbf29ce484222325ULL,start=now_ns();
    for(unsigned pass=0;pass<passes;pass++)for(unsigned i=0;i<ROWS;i++){
        const struct sample*r=rows+i;uint8_t buf[N*8+16];unsigned pad=1+i%8;unsigned s=r->sign;memcpy(buf+pad,op==1?r->ordered:r->raw,N*8);
        uint64_t got=op==0?p.sort[s](buf+pad,N*8,N):op==1?p.search[s](buf+pad,N*8,N,r->key):p.pair[s](buf+pad,N*8,N,r->key);
        digest=(digest^got)*0x100000001b3ULL;
        if(op!=1)for(unsigned j=0;j<N;j++){uint64_t v;memcpy(&v,buf+pad+8*j,8);digest=(digest^v)*0x100000001b3ULL;}
    }
    *ns=now_ns()-start;return digest;
}
int main(int argc,char**argv){
    if(argc!=5)return 2;
    struct profile p[2]={load(argv[1]),load(argv[2])};generate();preflight(p[0]);preflight(p[1]);
    const char*order=argv[3];const char*ops=argv[4];assert(strlen(order)==8&&strlen(ops)==3);
    for(unsigned oi=0;oi<3;oi++){
        unsigned op=(unsigned)(ops[oi]-'0');assert(op<3);unsigned warmorder=(order[0]=='A'?0:1);uint64_t t,warm=measure(p[warmorder],op,&t);assert(measure(p[1-warmorder],op,&t)==warm);
        for(unsigned i=0;i<8;i++){char v=order[i];assert(v=='A'||v=='B');uint64_t n,d=measure(p[v-'A'],op,&n);assert(d==warm);printf("%u,%u,%c,%llu,%016llx,%u\n",op,i,v,(unsigned long long)n,(unsigned long long)d,ROWS*(op==1?64:4));}
    }
    return 0;
}

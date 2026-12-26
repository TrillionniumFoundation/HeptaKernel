/* SPDX-License-Identifier: GPL-2.0-only */
/* Isolated host-only timing of two copied value adapters. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <assert.h>
#define ROWS 2048u
#define PASSES 16u
#define U32 0xffffffffULL
typedef uint64_t (*entry)(const void *, size_t, void *, size_t);
struct profile {entry stat,lat;};
struct row {uint64_t st[12],lt[11];};
static struct row rows[ROWS];
static uint64_t rng=0xc0f17e9abeULL;
static uint64_t next(void){rng += 0x9e3779b97f4a7c15ULL;uint64_t z=rng;z=(z^(z>>30))*0xbf58476d1ce4e5b9ULL;z=(z^(z>>27))*0x94d049bb133111ebULL;return z^(z>>31);}
static uint64_t min(uint64_t a,uint64_t b){return a<b?a:b;}
static uint64_t max(uint64_t a,uint64_t b){return a>b?a:b;}
static struct profile load(const char *path,const char *a,const char *b){
    void *h=dlopen(path, RTLD_NOW|RTLD_LOCAL);
    if(!h){fprintf(stderr,"%s\n",dlerror());exit(2);}
    struct profile p={(entry)dlsym(h,a),(entry)dlsym(h,b)};
    assert(p.stat&&p.lat);return p;
}
static void expected(const uint64_t *x,int lat,uint64_t out[5]){
    uint64_t mode=x[0],mean=x[1],mn=x[2],mx=x[3],count=x[4],batch=x[5],sc=x[9],sb=x[10];
    if(mode==0){out[0]=0;out[1]=UINT64_MAX;out[2]=out[3]=out[4]=0;return;}
    if(lat&&mode==2){memset(out,0,40);return;}
    if(lat&&mode==3){out[0]=mean+x[6];out[1]=mn+x[7];out[2]=out[3]=out[4]=0;return;}
    if(!lat&&mode==1){out[0]=mean;out[1]=min(mn,x[11]);out[2]=max(mx,x[11]);out[3]=(count+1)&U32;out[4]=batch+x[11];return;}
    uint64_t total=(count+sc)&U32;
    out[0]=mean;out[1]=mn;out[2]=mx;out[3]=count;out[4]=batch;
    if(total>count){out[0]=(sb+mean*count)/total;out[1]=min(mn,x[7]);out[2]=max(mx,x[8]);out[3]=total;}
}
static void generate(void){
    for(unsigned i=0;i<ROWS;i++){
        for(unsigned j=0;j<12;j++)rows[i].st[j]=next();
        for(unsigned j=0;j<11;j++)rows[i].lt[j]=next();
        rows[i].st[0]=i%3;rows[i].lt[0]=i%4;
        rows[i].st[4]&=U32;rows[i].st[9]&=U32;rows[i].lt[4]&=U32;rows[i].lt[9]&=U32;
        if(i%17==0){rows[i].st[4]=U32;rows[i].st[9]=1;rows[i].lt[4]=U32;rows[i].lt[9]=1;}
        if(i%23==0){rows[i].st[1]=1ULL<<63;rows[i].lt[1]=1ULL<<63;}
    }
}
static void preflight(struct profile p){
    for(unsigned i=0;i<ROWS;i++){
        uint8_t inbuf[128],before[128],outbuf[64];uint64_t want[5];
        unsigned offset=1+i%8;
        for(unsigned kind=0;kind<2;kind++){
            const void *data=kind?(void*)rows[i].lt:(void*)rows[i].st;size_t n=kind?88:96;entry f=kind?p.lat:p.stat;
            memset(inbuf,0x81,sizeof(inbuf));memcpy(inbuf+offset,data,n);memcpy(before,inbuf,sizeof(inbuf));memset(outbuf,0xaa,sizeof(outbuf));expected(data,kind,want);
            assert(f(inbuf+offset,n,outbuf+offset,40)==0);assert(!memcmp(inbuf,before,sizeof(inbuf)));assert(!memcmp(outbuf+offset,want,40));
            for(unsigned k=0;k<offset;k++)assert(outbuf[k]==0xaa);
            for(unsigned k=offset+40;k<sizeof(outbuf);k++)assert(outbuf[k]==0xaa);
            memset(outbuf,0xaa,sizeof(outbuf));assert(f(inbuf+offset,n-1,outbuf+offset,40)==(uint64_t)-22);for(unsigned k=0;k<sizeof(outbuf);k++)assert(outbuf[k]==0xaa);
        }
    }
}
static uint64_t now_ns(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;}
static uint64_t benchmark(struct profile p,uint64_t *elapsed){
    uint64_t out[5],digest=0xcbf29ce484222325ULL,start=now_ns();
    for(unsigned pass=0;pass<PASSES;pass++){
        for(unsigned i=0;i<ROWS;i++){
            assert(p.stat(rows[i].st,96,out,40)==0);
            for(unsigned j=0;j<5;j++)digest=(digest^out[j])*0x100000001b3ULL;
            assert(p.lat(rows[i].lt,88,out,40)==0);
            for(unsigned j=0;j<5;j++)digest=(digest^out[j])*0x100000001b3ULL;
        }
    }
    *elapsed=now_ns()-start;return digest;
}
int main(int argc,char **argv){
    if(argc!=5)return 2;
    struct profile p[3];
    p[0]=load(argv[1],"native_linux_blk_stat_mean_shared_values_v1","native_linux_blk_iolatency_mean_shared_values_v1");
    for(unsigned i=1;i<3;i++)p[i]=load(argv[i+1],"native_linux_blk_stat_access_shared_values_v1","native_linux_blk_iolatency_access_shared_values_v1");
    generate();for(unsigned i=0;i<3;i++)preflight(p[i]);
    uint64_t t,warm=benchmark(p[0],&t);assert(benchmark(p[1],&t)==warm);assert(benchmark(p[2],&t)==warm);
    const char *order=argv[4];assert(strlen(order)==18);
    for(unsigned i=0;i<18;i++){
        assert(order[i]>='A'&&order[i]<='C');
        uint64_t elapsed=0,d=benchmark(p[(unsigned)(order[i]-'A')],&elapsed);assert(d==warm);
        printf("%u,%c,%llu,%016llx\n",i,order[i],(unsigned long long)elapsed,(unsigned long long)d);
    }
    return 0;
}

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <sched.h>
#include <assert.h>
#include <inttypes.h>
#include <string.h>

struct row { uint64_t a,b,w; };
typedef uint64_t (*pow_fn)(uint64_t,uint32_t);
typedef uint64_t (*two_fn)(uint64_t,uint64_t);
typedef uint64_t (*one_fn)(uint64_t);
typedef uint32_t (*log_fn)(uint32_t);
struct funcs {pow_fn pow; two_fn two; one_fn one; log_fn log;};
static void *mustsym(void *h,const char *n){void *f=dlsym(h,n);assert(f);return f;}
static struct funcs bind(void *h,int kind,int native,int baseline){
    struct funcs r={0};
    if(kind==0)r.pow=(pow_fn)mustsym(h,baseline?"bench_id_pow":native?"native_linux_int_pow_scalar_v1":"int_pow");
    else if(kind==1)r.one=(one_fn)mustsym(h,baseline?"bench_id_one":native?"native_linux_int_sqrt64_v1":"int_sqrt");
    else if(kind==2)r.log=(log_fn)mustsym(h,baseline?"bench_id_log":native?"native_linux_intlog2_scalar_v1":"intlog2");
    else r.two=(two_fn)mustsym(h,baseline?"bench_id_two":native?"native_linux_div64_u64_scalar_v1":"bench_div64");
    return r;
}
static uint64_t value(struct funcs f,int kind,struct row r){
    if(kind==0)return f.pow(r.a,(uint32_t)r.b);
    if(kind==1)return f.one(r.a);
    if(kind==2)return f.log((uint32_t)r.a);
    return f.two(r.a,r.b);
}
static uint64_t now_ns(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;}
struct timing {uint64_t ns,sum;int cpu_start,cpu_end;};
__attribute__((noinline)) static struct timing timed(struct funcs f,int kind,const struct row *rows,size_t n,unsigned reps){
    uint64_t sum=0;int a=sched_getcpu();uint64_t t=now_ns();
    /* Identical loops per signature/function pointer, irrespective of provider. */
    if(kind==0)for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=f.pow(rows[i].a,(uint32_t)rows[i].b);
    else if(kind==1)for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=f.one(rows[i].a);
    else if(kind==2)for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=f.log((uint32_t)rows[i].a);
    else for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=f.two(rows[i].a,rows[i].b);
    uint64_t e=now_ns();int b=sched_getcpu();return(struct timing){e-t,sum,a,b};
}
int main(int c,char **v){
    assert(c==7);int kind=atoi(v[4]),reps=atoi(v[5]);assert(kind>=0&&kind<=3&&reps>=0);
    int order=atoi(v[6]);assert(order==0||order==1);
    void *orig=dlopen(v[1],RTLD_NOW|RTLD_LOCAL),*hia=dlopen(v[2],RTLD_NOW|RTLD_LOCAL);assert(orig&&hia);
    struct funcs a=bind(orig,kind,0,0),b=bind(hia,kind,1,0),id=bind(orig,kind,0,1);
    FILE *in=fopen(v[3],"rb");assert(in);size_t n=16384;struct row *r=malloc(n*sizeof *r);assert(r&&fread(r,sizeof *r,n,in)==n&&fgetc(in)==EOF);fclose(in);
    uint64_t expect=0,expect_id=0;
    for(size_t i=0;i<n;i++){
        uint64_t x=value(a,kind,r[i]),y=value(b,kind,r[i]);
        if(x!=r[i].w||y!=r[i].w){fprintf(stderr,"mismatch %zu %"PRIu64" %"PRIu64" %"PRIu64"\n",i,x,y,r[i].w);return 1;}
        expect+=r[i].w;expect_id+=kind==2?(uint32_t)r[i].a:r[i].a;
    }
    printf("CHECK %zu %"PRIu64"\n",n,expect);
    if(reps){
        /* Both providers have already executed one exact corpus during check.
           One additional warm full pass each; not timed in any reported arm. */
        assert(timed(a,kind,r,n,1).sum==expect);
        assert(timed(b,kind,r,n,1).sum==expect);
        struct timing floor=timed(id,kind,r,n,(unsigned)reps);assert(floor.sum==expect_id*(uint64_t)reps);
        printf("BASE %"PRIu64" %"PRIu64" %d %d\n",floor.ns,floor.sum,floor.cpu_start,floor.cpu_end);
        for(int block=0;block<2;block++){
            char first=(order^block)?'H':'C',second=first=='C'?'H':'C';
            char labels[]={first,second,second,first};
            for(int k=0;k<4;k++){
                struct timing x=timed(labels[k]=='C'?a:b,kind,r,n,(unsigned)reps);
                assert(x.sum==expect*(uint64_t)reps&&x.ns>0);
                printf("ARM %d %d %c %"PRIu64" %"PRIu64" %d %d\n",block,k,labels[k],x.ns,x.sum,x.cpu_start,x.cpu_end);
            }
        }
    }
    free(r);dlclose(hia);dlclose(orig);return 0;
}

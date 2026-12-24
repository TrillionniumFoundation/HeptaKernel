// SPDX-License-Identifier: GPL-2.0-only
// Actual six-word multi-arena ABI; all page addresses are metadata only.
#include <assert.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define GUARD UINT64_C(0xa55aa55a5aa55aa5)
#define MAGIC UINT64_C(3552580688320940353)
#define PAGE UINT64_C(4096)
#define BUSY UINT32_C(0x80000007)
#define MAX 264480
#ifdef MAX_LAYOUT
#define N 32
#define THREADS 2
#define ROUNDS 1
#define MAX_PAGES 65536
static uint64_t base[N];
static unsigned pages[N],reserved[N];
#else
#define N 3
#define THREADS 8
#define ROUNDS 48
#define MAX_PAGES 257
static uint64_t base[N]={0x900000,0x400000,0xa00000};
static unsigned pages[N]={3,17,257},reserved[N]={1,2,9};
#endif
static uint64_t total_free;
static size_t offsets[N+1],length;
static struct {uint64_t pre;unsigned char raw[MAX];uint64_t post;} state;
static unsigned char expected[MAX],initial[MAX];
static _Atomic unsigned live[N][MAX_PAGES];
static pthread_barrier_t barrier;
static _Atomic uint64_t attempts,accepted,busy,claims,releases,double_frees,checks,cross_arena,readonly;
typedef uint32_t (*entryfn)(void*,uint64_t,void*,uint64_t,void*,uint64_t);
static entryfn entry;
static uint64_t *descriptor;
struct response {uint64_t status,address,arena;};
static void store(unsigned char *p,uint64_t v){memcpy(p,&v,8);}
static void construct(unsigned char *p,int actual){
    memset(p,0,MAX);memcpy(p,"HKMA0001",8);store(p+8,1);store(p+16,N);
    for(unsigned i=0;i<=N;i++)store(p+24+8*i,offsets[i]);
    for(unsigned i=0;i<N;i++){
        unsigned char *r=p+offsets[i];store(r,MAGIC);store(r+8,pages[i]);store(r+16,base[i]);store(r+24,reserved[i]);
        unsigned free=0;
        for(unsigned j=0;j<pages[i];j++){int occupied=j<reserved[i]||(actual&&atomic_load(&live[i][j]));if(occupied)r[64+j/8]|=1U<<(j%8);else free++;}
        store(r+32,free);
    }
}
static struct response call(uint64_t op,uint64_t a){
    for(uint64_t i=0;i<UINT64_C(10000000);i++){
        struct {uint64_t pre,q[4],post;} req={GUARD,{op,a,0,0},GUARD};
        struct {uint64_t pre,r[3],post;} rep={GUARD,{UINT64_MAX,UINT64_MAX,UINT64_MAX},GUARD};
        atomic_fetch_add(&attempts,1);
        uint32_t rc=entry(req.q,32,rep.r,24,state.raw,length);
        assert(req.pre==GUARD&&req.post==GUARD&&req.q[0]==op&&req.q[1]==a&&!req.q[2]&&!req.q[3]&&rep.pre==GUARD&&rep.post==GUARD);
        if(rc==BUSY){assert(rep.r[0]==UINT64_MAX&&rep.r[1]==UINT64_MAX&&rep.r[2]==UINT64_MAX);atomic_fetch_add(&busy,1);sched_yield();continue;}
        assert(rc==rep.r[0]&&rc<8);atomic_fetch_add(&accepted,1);return (struct response){rc,rep.r[1],rep.r[2]};
    }abort();
}
static void sync_all(void){int r=pthread_barrier_wait(&barrier);assert(r==0||r==PTHREAD_BARRIER_SERIAL_THREAD);}
static void check_state(unsigned total_live){
    construct(expected,1);assert(state.pre==GUARD&&state.post==GUARD&&!memcmp(expected,state.raw,MAX));
    assert(descriptor[-1]==GUARD&&descriptor[3]==GUARD&&!(descriptor[0]&1023)&&descriptor[1]==0&&descriptor[2]==0&&(descriptor[0]>>10)==atomic_load(&accepted));
    unsigned live_count=0;for(unsigned i=0;i<N;i++)for(unsigned j=0;j<pages[i];j++)live_count+=atomic_load(&live[i][j])!=0;
    assert(live_count==total_live);atomic_fetch_add(&checks,1);
}
static void *worker(void *arg){
    unsigned id=(uintptr_t)arg;
    for(unsigned k=0;k<ROUNDS;k++){
        sync_all();struct response r=call(0,1);assert(r.status==0&&r.arena<N&&r.address>=base[r.arena]&&r.address<base[r.arena]+pages[r.arena]*PAGE&&r.address%PAGE==0);
        unsigned z=(r.address-base[r.arena])/PAGE;assert(z>=reserved[r.arena]);unsigned zero=0;assert(atomic_compare_exchange_strong(&live[r.arena][z],&zero,id+1));atomic_fetch_add(&claims,1);if(r.arena>0)atomic_fetch_add(&cross_arena,1);
        sync_all();if(id==0){check_state(THREADS);
#ifdef MAX_LAYOUT
            assert(atomic_load(&live[0][65535])&&atomic_load(&live[1][65535]));
#else
            assert(atomic_load(&live[0][1])&&atomic_load(&live[0][2]));for(unsigned j=2;j<8;j++)assert(atomic_load(&live[1][j]));
#endif
        }
        sync_all();unsigned tag=id+1;assert(atomic_compare_exchange_strong(&live[r.arena][z],&tag,0));struct response rel=call(1,r.address);assert(!rel.status&&rel.address==r.address&&rel.arena==r.arena);atomic_fetch_add(&releases,1);
        sync_all();if(id==0)check_state(0);sync_all();rel=call(1,r.address);assert(rel.status==7&&rel.address==0&&rel.arena==UINT64_MAX);atomic_fetch_add(&double_frees,1);sync_all();
        if(id==0){check_state(0);struct response q=call(2,0);assert(!q.status&&q.address==total_free&&q.arena==UINT64_MAX);atomic_fetch_add(&readonly,1);check_state(0);}
        sync_all();
    }return NULL;
}
int main(int argc,char **argv){
    assert(argc==2);void *l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);entry=(entryfn)dlsym(l,"candidate_native_disk_init_pmm_pages");uintptr_t(*addr)(void)=dlsym(l,"default_pmm_owner_fixture_address");assert(entry&&addr);descriptor=(uint64_t*)addr();
#ifdef MAX_LAYOUT
    for(unsigned i=0;i<N;i++){base[i]=(uint64_t)(N-i)*0x10000000;pages[i]=65536;reserved[i]=65535;}
#endif
    offsets[0]=32+8*N;for(unsigned i=0;i<N;i++){offsets[i+1]=offsets[i]+64+(pages[i]+7)/8;total_free+=pages[i]-reserved[i];}length=offsets[N];assert(length<=MAX);
#ifdef MAX_LAYOUT
    assert(length==MAX);
#endif
    state.pre=state.post=GUARD;construct(initial,0);memcpy(state.raw,initial,MAX);check_state(0);
    assert(!pthread_barrier_init(&barrier,NULL,THREADS));pthread_t tr[THREADS];for(unsigned i=0;i<THREADS;i++)assert(!pthread_create(&tr[i],NULL,worker,(void*)(uintptr_t)i));for(unsigned i=0;i<THREADS;i++)assert(!pthread_join(tr[i],NULL));assert(!pthread_barrier_destroy(&barrier));
    // A late arena corruption rejects earlier allocation without touching state.
    state.raw[offsets[N-1]+40]=1;memcpy(expected,state.raw,MAX);
    struct response bad=call(0,1);assert(bad.status==4&&bad.address==0&&bad.arena==UINT64_MAX&&!memcmp(expected,state.raw,MAX));memcpy(state.raw,initial,MAX);check_state(0);
    assert(atomic_load(&claims)==THREADS*ROUNDS&&atomic_load(&releases)==THREADS*ROUNDS&&atomic_load(&double_frees)==THREADS*ROUNDS&&atomic_load(&cross_arena)==(THREADS-(pages[0]-reserved[0]))*ROUNDS&&atomic_load(&readonly)==ROUNDS);
    printf("{\"status\":\"PASS\",\"arena_count\":%u,\"state_bytes\":%zu,\"actual_wrapper_attempts\":%"PRIu64",\"accepted_original_calls\":%"PRIu64",\"transport_busy\":%"PRIu64",\"claims\":%"PRIu64",\"releases\":%"PRIu64",\"legacy_double_free\":%"PRIu64",\"cross_arena_claims\":%"PRIu64",\"readonly_queries\":%"PRIu64",\"full_state_checks\":%"PRIu64",\"late_corruption_refusal\":1,\"duplicate_live_claims\":0}\n",N,length,atomic_load(&attempts),atomic_load(&accepted),atomic_load(&busy),atomic_load(&claims),atomic_load(&releases),atomic_load(&double_frees),atomic_load(&cross_arena),atomic_load(&readonly),atomic_load(&checks));
    assert(!dlclose(l));return 0;
}

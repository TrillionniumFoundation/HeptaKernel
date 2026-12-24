// SPDX-License-Identifier: GPL-2.0-only
// Actual original six-word default PMM ABI through the optional native owner.
#include <assert.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#define CAPACITY 8256
#define BASE UINT64_C(0x400000)
#define PAGE UINT64_C(4096)
#define MAGIC UINT64_C(0x314d4d504b484941)
#define GUARD UINT64_C(0xa55aa55a5aa55aa5)
#define BUSY UINT32_C(0x80000007)
typedef uint32_t (*entry_fn)(void*,uint64_t,void*,uint64_t,void*,uint64_t);
typedef uintptr_t (*owner_address_fn)(void);
static entry_fn entry;
static uint64_t *descriptor;
static struct {uint64_t pre;uint64_t bytes[CAPACITY/8];uint64_t post;} state;
static _Atomic unsigned live[65536];
static pthread_barrier_t barrier;
static unsigned pages,threads,rounds,mixed;
static const unsigned reserved=8;
static _Atomic uint64_t attempts,busy,accepted,claims,releases,double_frees,checks;
struct response{uint64_t status,value;};
static void sync_all(void){int r=pthread_barrier_wait(&barrier);assert(r==0||r==PTHREAD_BARRIER_SERIAL_THREAD);}
static struct response call(uint64_t op,uint64_t a,uint64_t b,uint64_t c){
    for(unsigned retry=0;retry<65536;retry++){
        struct {uint64_t pre,word[4],post;} req={GUARD,{op,a,b,c},GUARD};
        struct {uint64_t pre,word[2],post;} rep={GUARD,{UINT64_MAX,UINT64_MAX},GUARD};
        atomic_fetch_add(&attempts,1);
        uint32_t rc=entry(req.word,32,rep.word,16,state.bytes,CAPACITY);
        assert(req.pre==GUARD&&req.post==GUARD&&req.word[0]==op&&req.word[1]==a&&req.word[2]==b&&req.word[3]==c&&rep.pre==GUARD&&rep.post==GUARD);
        if(rc==BUSY){assert(rep.word[0]==UINT64_MAX&&rep.word[1]==UINT64_MAX);atomic_fetch_add(&busy,1);sched_yield();continue;}
        assert(!(rc&0x80000000U)&&rep.word[0]==rc);atomic_fetch_add(&accepted,1);
        return (struct response){rep.word[0],rep.word[1]};
    }
    fputs("bounded wrapper retry exhausted\n",stderr);abort();
}
static unsigned index_of(uint64_t address){assert(address>=BASE&&address<BASE+pages*PAGE&&address%PAGE==0);unsigned i=(address-BASE)/PAGE;assert(i>=reserved);return i;}
static void record_claim(unsigned id,uint64_t address,unsigned span){
    unsigned i=index_of(address);assert(i+span<=pages);
    for(unsigned j=0;j<span;j++){unsigned none=0;assert(atomic_compare_exchange_strong(&live[i+j],&none,id+1));}
    atomic_fetch_add(&claims,1);
}
static void record_release(unsigned id,uint64_t address,unsigned span){
    unsigned i=index_of(address);
    for(unsigned j=0;j<span;j++){unsigned tag=id+1;assert(atomic_compare_exchange_strong(&live[i+j],&tag,0));}
    struct response r=span==1?call(2,address,0,0):call(5,address,span,0);assert(r.status==0&&r.value==0);
    atomic_fetch_add(&releases,1);
}
static void check_state(unsigned extra){
    assert(state.pre==GUARD&&state.post==GUARD);
    uint64_t *w=state.bytes;assert(w[0]==MAGIC&&w[1]==pages&&w[2]==BASE&&w[3]==reserved&&w[4]==pages-reserved-extra&&w[5]==0&&w[6]==0&&w[7]==0);
    const unsigned char *bitmap=(const unsigned char*)w+64;
    for(unsigned i=0;i<pages;i++){unsigned occupied=(bitmap[i/8]>>(i%8))&1U;assert(occupied==(i<reserved||atomic_load(&live[i])!=0));if(extra)assert(occupied==(i<reserved+extra));}
    for(unsigned i=64+(pages+7)/8;i<CAPACITY;i++)assert(((const unsigned char*)w)[i]==0);
    assert(descriptor[-1]==GUARD&&descriptor[3]==GUARD&&(descriptor[0]&1023)==0&&descriptor[1]==0&&descriptor[2]==0);
    assert(descriptor[0]>>10==atomic_load(&accepted));atomic_fetch_add(&checks,1);
}
static void *worker(void *arg){
    unsigned id=(uintptr_t)arg;
    for(unsigned i=0;i<rounds;i++){
        sync_all();struct response r=call(4,2,1,0);assert(r.status==0);uint64_t address=r.value;record_claim(id,address,2);
        sync_all();if(id==0)check_state(2*threads);sync_all();
        record_release(id,address,2);
        sync_all();if(id==0)check_state(0);sync_all();
        r=call(5,address,2,0);assert(r.status==7&&r.value==0);atomic_fetch_add(&double_frees,1);
        sync_all();
    }
    for(unsigned i=0;i<mixed;i++){
        struct response r=call(1,1,0,0);assert(r.status==0);record_claim(id,r.value,1);
        record_release(id,r.value,1);
    }
    return NULL;
}
int main(int argc,char **argv){
    assert(argc==5);pages=strtoul(argv[2],NULL,10);threads=strtoul(argv[3],NULL,10);rounds=strtoul(argv[4],NULL,10);mixed=pages==65536?2:64;
    assert(pages>=reserved+2*threads&&pages<=65536&&threads>0&&threads<=32&&rounds>0);
    void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);entry=(entry_fn)dlsym(lib,"f0");
    owner_address_fn address=(owner_address_fn)dlsym(lib,"default_pmm_owner_fixture_address");assert(entry&&address);descriptor=(uint64_t*)address();assert(descriptor[-1]==GUARD&&descriptor[3]==GUARD&&descriptor[0]==0);
    state.pre=state.post=GUARD;
    struct response r=call(0,pages,BASE,reserved);assert(r.status==0&&r.value==pages-reserved);check_state(0);
    assert(!pthread_barrier_init(&barrier,NULL,threads));pthread_t t[32];
    for(unsigned i=0;i<threads;i++)assert(!pthread_create(&t[i],NULL,worker,(void*)(uintptr_t)i));
    for(unsigned i=0;i<threads;i++)assert(!pthread_join(t[i],NULL));
    assert(!pthread_barrier_destroy(&barrier));r=call(3,0,0,0);assert(r.status==0&&r.value==pages-reserved);check_state(0);
    uint64_t claim=atomic_load(&claims);assert(claim==atomic_load(&releases)&&claim==(uint64_t)threads*(rounds+mixed));
    printf("{\"status\":\"PASS\",\"pages\":%u,\"threads\":%u,\"rounds\":%u,\"mixed_per_thread\":%u,\"actual_wrapper_attempts\":%"PRIu64",\"accepted_original_pmm_calls\":%"PRIu64",\"transport_busy\":%"PRIu64",\"claims\":%"PRIu64",\"releases\":%"PRIu64",\"legacy_double_free\":%"PRIu64",\"complete_owner_state_checks\":%"PRIu64",\"duplicate_live_claims\":0}\n",
        pages,threads,rounds,mixed,atomic_load(&attempts),atomic_load(&accepted),atomic_load(&busy),claim,atomic_load(&releases),atomic_load(&double_frees),atomic_load(&checks));
    assert(!dlclose(lib));return 0;
}

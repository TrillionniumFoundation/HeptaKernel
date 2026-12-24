// SPDX-License-Identifier: GPL-2.0-only
// Independent pthread owner monitor; no candidate mutation is performed here.
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
enum {THREADS=32, ROUNDS=100, MIXED=500};
#define PAGE UINT64_C(4096)
#define B0 UINT64_C(0x400000)
#define B1 UINT64_C(0x600000)
#define MASK ((UINT64_C(1)<<52)-1)
#define GUARD0 UINT64_C(0x13579bdf2468ace0)
#define GUARD1 UINT64_C(0xfedcba9876543210)
#define INITIAL UINT64_C(0x760103)
#define FULL UINT64_C(0xffff)
typedef uint64_t (*entry_fn)(uint64_t,uint64_t,uint64_t,uint64_t);
static entry_fn entry;
static struct {uint64_t pre; _Atomic uint64_t words[4]; uint64_t post;} owner;
static pthread_barrier_t barrier;
static _Atomic uint32_t live;
static _Atomic uint64_t good_claim, good_release, no_space, busy, release_busy, invalid, calls, epoch_ok;
static void sync_all(void) {int rc=pthread_barrier_wait(&barrier);assert(rc==0||rc==PTHREAD_BARRIER_SERIAL_THREAD);}
static uint64_t call(unsigned op,uint64_t address){
    atomic_fetch_add(&calls,1);
    return entry((uintptr_t)owner.words,sizeof(owner.words),op,address);
}
static void release_owned(uint64_t address){
    for(unsigned attempt=0;attempt<256;attempt++){
        uint64_t raw=call(1,address);
        if(raw==address){atomic_fetch_add(&good_release,1);return;}
        if(raw==(UINT64_C(7)<<52)){atomic_fetch_add(&release_busy,1);continue;}
        fprintf(stderr,"release error status=%"PRIu64" value=%"PRIu64" owner_state=%"PRIu64"\n",raw>>52,raw&MASK,atomic_load(&owner.words[0]));
        abort();
    }
    fputs("bounded caller release retry exhausted\n",stderr);abort();
}
static unsigned address_bit(uint64_t address){
    unsigned idx;
    if(address>=B0&&address<B0+8*PAGE)idx=(address-B0)/PAGE;
    else {assert(address>=B1&&address<B1+8*PAGE);idx=8+(address-B1)/PAGE;}
    assert(address%PAGE==0 && idx!=0 && idx!=1 && idx!=8);return UINT32_C(1)<<idx;
}
static void verify_owner(uint64_t expected,uint64_t epoch){
    uint64_t actual=atomic_load_explicit(&owner.words[0],memory_order_seq_cst);
    assert((actual&UINT64_C(0xffffff))==expected);
    assert(actual>>24==epoch);
    assert(owner.pre==GUARD0&&owner.post==GUARD1);
    assert(atomic_load(&owner.words[1])==B0&&atomic_load(&owner.words[2])==B1&&atomic_load(&owner.words[3])==UINT64_C(0x102));
    atomic_fetch_add(&epoch_ok,1);
}
static void *worker(void *argument){
    size_t id=(size_t)argument;
    for(unsigned round=0;round<ROUNDS;round++){
        sync_all();
        uint64_t raw=call(0,0),status=raw>>52,address=raw&MASK;
        unsigned bit=0;
        if(status==0){bit=address_bit(address);assert(!(atomic_fetch_or(&live,bit)&bit));atomic_fetch_add(&good_claim,1);}
        else{assert(status==5&&address==0);atomic_fetch_add(&no_space,1);}
        sync_all();
        if(id==0){assert(atomic_load(&live)==UINT32_C(0xfefc));verify_owner(FULL,(uint64_t)round*26+13);}
        sync_all();
        if(bit){assert(atomic_fetch_and(&live,~bit)&bit);release_owned(address);}
        sync_all();
        if(id==0){assert(!atomic_load(&live));verify_owner(INITIAL,(uint64_t)(round+1)*26);}
        sync_all();
        assert(call(1,B0+2*PAGE)==(UINT64_C(6)<<52));atomic_fetch_add(&invalid,1);
        sync_all();
    }
    for(unsigned i=0;i<MIXED;i++){
        uint64_t raw=call(0,0),status=raw>>52,address=raw&MASK;
        if(status==5){atomic_fetch_add(&no_space,1);continue;}
        if(status==7){atomic_fetch_add(&busy,1);continue;}
        assert(status==0);
        unsigned bit=address_bit(address);assert(!(atomic_fetch_or(&live,bit)&bit));atomic_fetch_add(&good_claim,1);
        assert(atomic_fetch_and(&live,~bit)&bit);
        release_owned(address);
    }
    return NULL;
}
int main(int argc,char **argv){
    assert(argc==2);void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);
    entry=(entry_fn)dlsym(lib,"f0");assert(entry);
    owner.pre=GUARD0;owner.post=GUARD1;
    assert((uintptr_t)owner.words%8==0&&atomic_is_lock_free(&owner.words[0]));
    atomic_init(&owner.words[0],INITIAL);atomic_init(&owner.words[1],B0);atomic_init(&owner.words[2],B1);atomic_init(&owner.words[3],0x102);
    assert(!pthread_barrier_init(&barrier,NULL,THREADS));
    pthread_t threads[THREADS];
    for(size_t i=0;i<THREADS;i++)assert(!pthread_create(&threads[i],NULL,worker,(void*)i));
    for(size_t i=0;i<THREADS;i++)assert(!pthread_join(threads[i],NULL));
    assert(!pthread_barrier_destroy(&barrier));assert(!atomic_load(&live));
    uint64_t claims=atomic_load(&good_claim), releases=atomic_load(&good_release);
    assert(claims==releases&&claims>=ROUNDS*13);
    verify_owner(INITIAL,claims+releases);
    printf("{\"status\":\"PASS\",\"actual_calls\":%"PRIu64",\"threads\":%d,\"rounds\":%d,\"mixed_iterations_per_thread\":%d,\"successful_claims\":%"PRIu64",\"successful_releases\":%"PRIu64",\"no_space\":%"PRIu64",\"busy\":%"PRIu64",\"release_busy\":%"PRIu64",\"invalid_double_release\":%"PRIu64",\"exact_state_epoch_checks\":%"PRIu64",\"duplicate_live_claims\":0}\n",
        atomic_load(&calls),THREADS,ROUNDS,MIXED,claims,releases,atomic_load(&no_space),atomic_load(&busy),atomic_load(&release_busy),atomic_load(&invalid),atomic_load(&epoch_ok));
    assert(!dlclose(lib));
}

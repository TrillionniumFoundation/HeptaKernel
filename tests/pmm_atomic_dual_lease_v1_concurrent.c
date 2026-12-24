// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
enum {THREADS=32,ROUNDS=32,MIXED=250,RETRIES=65536};
#define B0 UINT64_C(0x400000)
#define B1 UINT64_C(0x600000)
#define PAGE UINT64_C(4096)
#define MASK ((UINT64_C(1)<<52)-1)
#define GUARD0 UINT64_C(0x13579bdf2468ace0)
#define GUARD1 UINT64_C(0xfedcba9876543210)
#define INIT UINT64_C(0x760103)
typedef uint64_t (*entry_fn)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
static entry_fn entry;
static struct {uint64_t pre;_Atomic uint64_t words[22];uint64_t post;} owner;
static _Atomic uint64_t live[16],calls,query_busy,claim_busy,claim_stale,frozen_stale_claims,release_busy,stale_busy,claims,releases,no_space,stale_refused,cancelled,recoveries,state_checks;
static pthread_barrier_t barrier;
static void sync_all(void){int r=pthread_barrier_wait(&barrier);assert(r==0||r==PTHREAD_BARRIER_SERIAL_THREAD);}
static uint64_t call(unsigned op,uint64_t addr,uint64_t token,unsigned cancel){
    atomic_fetch_add(&calls,1);return entry((uintptr_t)owner.words,sizeof(owner.words),op,addr,token,cancel);
}
static unsigned index_of(uint64_t addr){
    assert(addr%PAGE==0);
    unsigned idx=addr>=B0&&addr<B0+8*PAGE?(addr-B0)/PAGE:8+(addr-B1)/PAGE;
    assert(idx<16&&idx!=0&&idx!=1&&idx!=8);return idx;
}
static int claim(uint64_t *addr,uint64_t *tok){
    for(unsigned i=0;i<RETRIES;i++){
        uint64_t t=call(2,0,0,0),status=t>>52;
        if(status==7){atomic_fetch_add(&query_busy,1);sched_yield();continue;}
        assert(status==0&&t!=0);
        uint64_t raw=call(0,0,t,0);status=raw>>52;
        if(status==7){atomic_fetch_add(&claim_busy,1);sched_yield();continue;}
        if(status==9){atomic_fetch_add(&claim_stale,1);sched_yield();continue;}
        if(status==5){atomic_fetch_add(&no_space,1);return 0;}
        assert(status==0);
        unsigned idx=index_of(raw);uint64_t zero=0;
        assert(atomic_compare_exchange_strong(&live[idx],&zero,t));
        atomic_fetch_add(&claims,1);*addr=raw;*tok=t;return 1;
    }
    fputs("bounded claim retry exhausted\n",stderr);abort();
}
static uint64_t snapshot_credential(void){
    for(unsigned i=0;i<RETRIES;i++){
        uint64_t raw=call(2,0,0,0);
        if(raw==(UINT64_C(7)<<52)){atomic_fetch_add(&query_busy,1);sched_yield();continue;}
        assert(raw>>52==0&&raw!=0);return raw;
    }
    fputs("bounded snapshot retry exhausted\n",stderr);abort();
}
static int claim_frozen(uint64_t token,uint64_t *addr){
    for(unsigned i=0;i<RETRIES;i++){
        uint64_t raw=call(0,0,token,0);unsigned status=raw>>52;
        if(status==7){atomic_fetch_add(&claim_busy,1);sched_yield();continue;}
        if(status==9){atomic_fetch_add(&frozen_stale_claims,1);return 0;}
        assert(status==0);
        unsigned idx=index_of(raw);uint64_t zero=0;
        assert(atomic_compare_exchange_strong(&live[idx],&zero,token));
        atomic_fetch_add(&claims,1);*addr=raw;return 1;
    }
    fputs("bounded frozen claim retry exhausted\n",stderr);abort();
}
static void release_owned(uint64_t addr,uint64_t tok){
    unsigned idx=index_of(addr);uint64_t expected=tok;
    assert(atomic_compare_exchange_strong(&live[idx],&expected,0));
    for(unsigned i=0;i<RETRIES;i++){
        uint64_t raw=call(1,addr,tok,0);
        if(raw==addr){atomic_fetch_add(&releases,1);return;}
        if(raw==(UINT64_C(7)<<52)){atomic_fetch_add(&release_busy,1);sched_yield();continue;}
        fprintf(stderr,"valid release rejected status=%"PRIu64"\n",raw>>52);abort();
    }
    fputs("bounded release retry exhausted\n",stderr);abort();
}
static void stale(uint64_t addr,uint64_t tok){
    for(unsigned i=0;i<RETRIES;i++){
        uint64_t raw=call(1,addr,tok,0);
        if(raw==(UINT64_C(7)<<52)){atomic_fetch_add(&stale_busy,1);sched_yield();continue;}
        assert(raw==(UINT64_C(9)<<52));atomic_fetch_add(&stale_refused,1);return;
    }
    fputs("bounded stale retry exhausted\n",stderr);abort();
}
static void check_state(uint64_t expected,uint64_t inc,uint64_t epoch,int full){
    assert(owner.pre==GUARD0&&owner.post==GUARD1);
    assert(atomic_load(&owner.words[0])==0);
    uint64_t word=atomic_load(&owner.words[1]);
    assert((word&UINT64_C(0xffffff))==expected&&word>>24==epoch);
    assert(atomic_load(&owner.words[2])==B0&&atomic_load(&owner.words[3])==B1&&atomic_load(&owner.words[4])==0x102&&atomic_load(&owner.words[5])==inc);
    for(unsigned i=0;i<16;i++){
        uint64_t tok=atomic_load(&owner.words[6+i]);
        assert(tok==atomic_load(&live[i]));
        if(full&&i!=0&&i!=1&&i!=8)assert(tok>>40==inc&&tok!=0);
        else assert(tok==0);
        if(tok)for(unsigned j=0;j<i;j++)assert(tok!=atomic_load(&owner.words[6+j]));
    }
    atomic_fetch_add(&state_checks,1);
}
static void *worker(void *arg){
    size_t id=(size_t)arg;
    for(unsigned round=0;round<ROUNDS;round++){
        uint64_t addr=0,tok=0;
        sync_all();tok=snapshot_credential();sync_all();int own=claim_frozen(tok,&addr);
        sync_all();if(!own)own=claim(&addr,&tok);
        sync_all();if(id==0)check_state(0xffff,round+1,13,1);
        sync_all();if(own)release_owned(addr,tok);
        sync_all();if(id==0){check_state(INIT,round+1,26,0);assert(call(3,0,round+1,0)==round+2);atomic_fetch_add(&recoveries,1);check_state(INIT,round+2,0,0);}
        sync_all();if(own)stale(addr,tok);
        sync_all();
    }
    for(unsigned i=0;i<MIXED;i++){
        assert(call(2,0,0,1)==(UINT64_C(10)<<52));atomic_fetch_add(&cancelled,1);
        uint64_t addr=0,tok=0;
        if(claim(&addr,&tok)){release_owned(addr,tok);stale(addr,tok);}
    }
    return NULL;
}
int main(int argc,char **argv){
    assert(argc==2);void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);
    entry=(entry_fn)dlsym(lib,"f0");assert(entry);owner.pre=GUARD0;owner.post=GUARD1;
    assert((uintptr_t)owner.words%8==0&&atomic_is_lock_free(&owner.words[0]));
    atomic_init(&owner.words[0],0);atomic_init(&owner.words[1],INIT);atomic_init(&owner.words[2],B0);atomic_init(&owner.words[3],B1);atomic_init(&owner.words[4],0x102);atomic_init(&owner.words[5],1);
    for(unsigned i=0;i<16;i++){atomic_init(&owner.words[6+i],0);atomic_init(&live[i],0);}
    assert(!pthread_barrier_init(&barrier,NULL,THREADS));pthread_t t[THREADS];
    for(size_t i=0;i<THREADS;i++)assert(!pthread_create(&t[i],NULL,worker,(void*)i));
    for(unsigned i=0;i<THREADS;i++)assert(!pthread_join(t[i],NULL));
    assert(!pthread_barrier_destroy(&barrier));uint64_t success=atomic_load(&claims);
    assert(success==atomic_load(&releases)&&success==atomic_load(&stale_refused)&&success>=ROUNDS*13);
    assert(atomic_load(&frozen_stale_claims)==ROUNDS*(THREADS-1));
    check_state(INIT,ROUNDS+1,2*(success-ROUNDS*13),0);
    printf("{\"status\":\"PASS\",\"actual_calls\":%"PRIu64",\"threads\":%d,\"rounds\":%d,\"mixed_iterations_per_thread\":%d,\"claims\":%"PRIu64",\"releases\":%"PRIu64",\"stale_refused\":%"PRIu64",\"cancelled\":%"PRIu64",\"recoveries\":%"PRIu64",\"state_checks\":%"PRIu64",\"query_busy\":%"PRIu64",\"claim_busy\":%"PRIu64",\"claim_stale\":%"PRIu64",\"frozen_stale_claims\":%"PRIu64",\"release_busy\":%"PRIu64",\"stale_busy\":%"PRIu64",\"no_space\":%"PRIu64",\"duplicate_live_claims\":0}\n",
    atomic_load(&calls),THREADS,ROUNDS,MIXED,success,atomic_load(&releases),atomic_load(&stale_refused),atomic_load(&cancelled),atomic_load(&recoveries),atomic_load(&state_checks),atomic_load(&query_busy),atomic_load(&claim_busy),atomic_load(&claim_stale),atomic_load(&frozen_stale_claims),atomic_load(&release_busy),atomic_load(&stale_busy),atomic_load(&no_space));
    assert(!dlclose(lib));return 0;
}

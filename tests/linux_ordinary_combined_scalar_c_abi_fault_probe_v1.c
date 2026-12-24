/* Diagnostic-only variant: same16KiB/4KiB protected stack plus separate signal altstack; no acceptance claim. */
// SPDX-License-Identifier: GPL-2.0-only
// Actual protected 16KiB host pthread stack; not a kernel deployment claim.
#define _GNU_SOURCE
#include <assert.h>
#include "ordinary_combined_scalar_v1.h"
#include <link.h>
#include <ucontext.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define STACK 16384
#define RESERVE 4096
_Static_assert(sizeof(int64_t)==8 && sizeof(int32_t)==4 && INT64_MIN == -INT64_MAX-1,"copied x86-64 signed ABI");
static int64_t signed64(uint64_t v){int64_t out;memcpy(&out,&v,8);return out;}
static int32_t signed32(uint64_t v){uint32_t lo=(uint32_t)v;int32_t out;memcpy(&out,&lo,4);return out;}
static const unsigned char *corpus;
static size_t bytes;
static void *stack_base;
static void *alternate;
static uintptr_t math_base;
struct fault_record {int64_t address_from_stack_base;int64_t rsp_from_stack_base;uint64_t rip_from_math_base;uint32_t signal_number;uint32_t si_code;};
static void report_fault(int sig,siginfo_t *info,void *ctx){
    ucontext_t *uc=(ucontext_t*)ctx;struct fault_record rec;
    rec.address_from_stack_base=(int64_t)((uintptr_t)info->si_addr-(uintptr_t)stack_base);
    rec.rsp_from_stack_base=(int64_t)((uintptr_t)uc->uc_mcontext.gregs[REG_RSP]-(uintptr_t)stack_base);
    rec.rip_from_math_base=(uintptr_t)uc->uc_mcontext.gregs[REG_RIP]-math_base;rec.signal_number=(uint32_t)sig;rec.si_code=(uint32_t)info->si_code;
    (void)write(2,&rec,sizeof(rec));_exit(139);
}
static uint64_t calls,mismatches,distinct;static bool seen[290];
static uint64_t load(const unsigned char *p){uint64_t v;memcpy(&v,p,8);return v;}
static void *worker(void *unused){
    (void)unused;
    stack_t sigstack={.ss_sp=alternate,.ss_size=65536,.ss_flags=0};assert(!sigaltstack(&sigstack,NULL));
    pthread_attr_t attr;assert(!pthread_getattr_np(pthread_self(),&attr));void *base;size_t length;assert(!pthread_attr_getstack(&attr,&base,&length));assert(base==stack_base&&length==STACK);assert(!pthread_attr_destroy(&attr));
    volatile unsigned char reserve[RESERVE];
    for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*13+7);
    size_t pos=0;
    while(pos<bytes){
        assert(bytes-pos>=72);
        uint64_t idx=load(corpus+pos),arity=load(corpus+pos+8),a=load(corpus+pos+16),b=load(corpus+pos+24),c=load(corpus+pos+32),d=load(corpus+pos+40),e=load(corpus+pos+48),f=load(corpus+pos+56),expected=load(corpus+pos+64);
        assert(idx<290 && arity<=6);if(!seen[idx]){seen[idx]=true;distinct++;}
        pos+=72;uint64_t got;
        switch(idx){
#include "combined_invoke.inc"
        default:abort();
        }
        mismatches+=got!=expected;calls++;
    }
    assert(pos==bytes);
    for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*13+7));
    return NULL;
}
static void fault(const volatile unsigned char *p){
    pid_t child=fork();assert(child>=0);if(child==0){volatile unsigned char c=*p;(void)c;_exit(1);}
    int status;assert(waitpid(child,&status,0)==child&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGSEGV);
}
static unsigned math_loaded,extension_loaded,old_pack_loaded;
static int loaded(struct dl_phdr_info *info,size_t size,void *opaque){
    (void)size;(void)opaque;const char *name=info->dlpi_name;const char *p=strrchr(name,'/');p=p?p+1:name;
    if(!strcmp(p,"ordinary_math_v15.so")){math_loaded++;math_base=info->dlpi_addr;}extension_loaded+=!strcmp(p,"ordinary_scalar_extension_v1.so");old_pack_loaded+=!strcmp(p,"ordinary_scalar_pack.so")||!strcmp(p,"native_linux_bitrev16_value_v1.so");
    return 0;
}
int main(int argc,char **argv){
    assert(argc==2);assert(!dl_iterate_phdr(loaded,NULL));assert(math_loaded==1&&extension_loaded==1&&old_pack_loaded==0);
    int fd=open(argv[1],O_RDONLY);assert(fd>=0);struct stat st;assert(!fstat(fd,&st)&&st.st_size>0);bytes=st.st_size;corpus=mmap(NULL,bytes,PROT_READ,MAP_PRIVATE,fd,0);assert(corpus!=MAP_FAILED);assert(!close(fd));
    long page=sysconf(_SC_PAGESIZE);assert(page==4096);unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);stack_base=mapping+page;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE));
    fault(mapping);fault(mapping+page+STACK);
    alternate=mmap(NULL,65536,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(alternate!=MAP_FAILED);
    struct sigaction action={0};action.sa_sigaction=report_fault;sigemptyset(&action.sa_mask);action.sa_flags=SA_SIGINFO|SA_ONSTACK;assert(!sigaction(SIGSEGV,&action,NULL));
    pthread_attr_t attr;assert(!pthread_attr_init(&attr)&&!pthread_attr_setguardsize(&attr,0)&&!pthread_attr_setstack(&attr,stack_base,STACK));pthread_t t;assert(!pthread_create(&t,&attr,worker,NULL));assert(!pthread_join(t,NULL)&&!pthread_attr_destroy(&attr));
    printf("{\"status\":\"%s\",\"mismatches\":%"PRIu64",\"actual_native_calls\":%"PRIu64",\"distinct_native_exports_called\":%"PRIu64",\"actual_stack_bytes\":%u,\"caller_reserve_bytes_verified\":%u,\"actual_guard_faults\":2,\"read_only_corpus\":true,\"math_provider_loaded\":%u,\"extension_loaded\":%u,\"old_full_pack_loaded\":%u}\n",mismatches?"FAIL":"PASS",mismatches,calls,distinct,STACK,RESERVE,math_loaded,extension_loaded,old_pack_loaded);
    assert(!munmap(mapping,STACK+2*page)&&!munmap((void*)corpus,bytes));return mismatches?1:0;
}

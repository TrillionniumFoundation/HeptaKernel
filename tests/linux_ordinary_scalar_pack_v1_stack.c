// SPDX-License-Identifier: GPL-2.0-only
// Actual protected 16KiB host pthread stack; not a kernel deployment claim.
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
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
typedef uint64_t (*fn1)(uint64_t);
typedef uint64_t (*fn2)(uint64_t,uint64_t);
typedef uint64_t (*fn3)(uint64_t,uint64_t,uint64_t);
typedef uint64_t (*fn4)(uint64_t,uint64_t,uint64_t,uint64_t);
struct entry {const char *name;unsigned arity;};
#include "names.inc"
static void *functions[sizeof(names)/sizeof(names[0])];
static const unsigned char *corpus;
static size_t bytes;
static void *stack_base;
static uint64_t calls;
static uint64_t load(const unsigned char *p){uint64_t v;memcpy(&v,p,8);return v;}
static void *worker(void *unused){
    (void)unused;
    pthread_attr_t attr;assert(!pthread_getattr_np(pthread_self(),&attr));void *base;size_t length;assert(!pthread_attr_getstack(&attr,&base,&length));assert(base==stack_base&&length==STACK);assert(!pthread_attr_destroy(&attr));
    volatile unsigned char reserve[RESERVE];
    for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*13+7);
    size_t pos=0;
    while(pos<bytes){
        assert(bytes-pos>=56);
        uint64_t idx=load(corpus+pos),arity=load(corpus+pos+8),a=load(corpus+pos+16),b=load(corpus+pos+24),c=load(corpus+pos+32),d=load(corpus+pos+40),expected=load(corpus+pos+48);
        assert(idx<sizeof(names)/sizeof(names[0]) && arity==names[idx].arity);
        pos+=56;uint64_t got;
        switch(arity){case 1:got=((fn1)functions[idx])(a);break;case 2:got=((fn2)functions[idx])(a,b);break;case 3:got=((fn3)functions[idx])(a,b,c);break;case 4:got=((fn4)functions[idx])(a,b,c,d);break;default:abort();}
        assert(got==expected);calls++;
    }
    assert(pos==bytes);
    for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*13+7));
    return NULL;
}
static void fault(const volatile unsigned char *p){
    pid_t child=fork();assert(child>=0);if(child==0){volatile unsigned char c=*p;(void)c;_exit(1);}
    int status;assert(waitpid(child,&status,0)==child&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGSEGV);
}
int main(int argc,char **argv){
    assert(argc==3);void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);for(unsigned i=0;i<sizeof(names)/sizeof(names[0]);i++){functions[i]=dlsym(lib,names[i].name);assert(functions[i]);}
    int fd=open(argv[2],O_RDONLY);assert(fd>=0);struct stat st;assert(!fstat(fd,&st)&&st.st_size>0);bytes=st.st_size;corpus=mmap(NULL,bytes,PROT_READ,MAP_PRIVATE,fd,0);assert(corpus!=MAP_FAILED);assert(!close(fd));
    long page=sysconf(_SC_PAGESIZE);assert(page==4096);unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);stack_base=mapping+page;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE));
    fault(mapping);fault(mapping+page+STACK);
    pthread_attr_t attr;assert(!pthread_attr_init(&attr)&&!pthread_attr_setguardsize(&attr,0)&&!pthread_attr_setstack(&attr,stack_base,STACK));pthread_t t;assert(!pthread_create(&t,&attr,worker,NULL));assert(!pthread_join(t,NULL)&&!pthread_attr_destroy(&attr));
    printf("{\"status\":\"PASS\",\"actual_native_calls\":%"PRIu64",\"actual_stack_bytes\":%u,\"caller_reserve_bytes_verified\":%u,\"actual_guard_faults\":2,\"read_only_corpus\":true}\n",calls,STACK,RESERVE);
    assert(!munmap(mapping,STACK+2*page)&&!munmap((void*)corpus,bytes)&&!dlclose(lib));return 0;
}

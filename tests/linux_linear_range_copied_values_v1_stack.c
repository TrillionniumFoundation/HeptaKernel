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
typedef uint64_t (*count_fn)(uint32_t,uint32_t,uint64_t);
typedef uint64_t (*max_fn)(uint32_t,uint32_t,uint32_t,uint32_t);
typedef uint64_t (*range_fn)(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
static count_fn count;static max_fn maxval;static range_fn rest[4];
static const char *names[4]={"native_linux_linear_range_get_v1","native_linux_linear_range_low_v1","native_linux_linear_range_high_v1","native_linux_linear_range_within_v1"};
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
        uint64_t op=load(corpus+pos),m=load(corpus+pos+8),l=load(corpus+pos+16),h=load(corpus+pos+24),s=load(corpus+pos+32),q=load(corpus+pos+40),expected=load(corpus+pos+48);assert(op<6);
        pos+=56;uint64_t got=op==0?count(l,h,q):op==1?maxval(m,l,h,s):rest[op-2](m,l,h,s,q);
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
    assert(argc==3);void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);count=(count_fn)dlsym(lib,"native_linux_linear_range_count_v1");maxval=(max_fn)dlsym(lib,"native_linux_linear_range_max_v1");assert(count&&maxval);for(unsigned i=0;i<4;i++){rest[i]=(range_fn)dlsym(lib,names[i]);assert(rest[i]);}
    int fd=open(argv[2],O_RDONLY);assert(fd>=0);struct stat st;assert(!fstat(fd,&st)&&st.st_size>0);bytes=st.st_size;corpus=mmap(NULL,bytes,PROT_READ,MAP_PRIVATE,fd,0);assert(corpus!=MAP_FAILED);assert(!close(fd));
    long page=sysconf(_SC_PAGESIZE);assert(page==4096);unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);stack_base=mapping+page;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE));
    fault(mapping);fault(mapping+page+STACK);
    pthread_attr_t attr;assert(!pthread_attr_init(&attr)&&!pthread_attr_setguardsize(&attr,0)&&!pthread_attr_setstack(&attr,stack_base,STACK));pthread_t t;assert(!pthread_create(&t,&attr,worker,NULL));assert(!pthread_join(t,NULL)&&!pthread_attr_destroy(&attr));
    printf("{\"status\":\"PASS\",\"actual_native_calls\":%"PRIu64",\"actual_stack_bytes\":%u,\"caller_reserve_bytes_verified\":%u,\"actual_guard_faults\":2,\"read_only_corpus\":true}\n",calls,STACK,RESERVE);
    assert(!munmap(mapping,STACK+2*page)&&!munmap((void*)corpus,bytes)&&!dlclose(lib));return 0;
}

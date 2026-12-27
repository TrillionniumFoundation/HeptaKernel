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
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define STACK 16384
#define RESERVE 4096
typedef uint64_t (*abs_fn)(uint64_t,uint64_t);
typedef uint64_t (*diff_fn)(uint64_t,uint64_t,uint64_t);
typedef bool (*abs_ok_fn)(uint64_t,uint64_t);
typedef bool (*diff_ok_fn)(uint64_t,uint64_t,uint64_t);
static abs_fn af;
static diff_fn df;
static abs_ok_fn aof;
static diff_ok_fn dof;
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
        uint64_t k=load(corpus+pos),x=load(corpus+pos+8),y=load(corpus+pos+16);
        uint64_t av=load(corpus+pos+24),dv=load(corpus+pos+32),ao=load(corpus+pos+40),doo=load(corpus+pos+48);
        assert(k<8 && ao<=1 && doo<=1);
        pos+=56;assert(af(k,x)==av && df(k,x,y)==dv && aof(k,x)==ao && dof(k,x,y)==doo);calls+=4;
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
    assert(argc==3);void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);af=(abs_fn)dlsym(lib,"native_linux_narrow_abs_scalar_v1");df=(diff_fn)dlsym(lib,"native_linux_narrow_abs_diff_scalar_v1");aof=(abs_ok_fn)dlsym(lib,"native_linux_narrow_abs_strict_ok_v1");dof=(diff_ok_fn)dlsym(lib,"native_linux_narrow_abs_diff_strict_ok_v1");assert(af&&df&&aof&&dof);
    int fd=open(argv[2],O_RDONLY);assert(fd>=0);struct stat st;assert(!fstat(fd,&st)&&st.st_size>0);bytes=st.st_size;corpus=mmap(NULL,bytes,PROT_READ,MAP_PRIVATE,fd,0);assert(corpus!=MAP_FAILED);assert(!close(fd));
    long page=sysconf(_SC_PAGESIZE);assert(page==4096);unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);stack_base=mapping+page;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE));
    fault(mapping);fault(mapping+page+STACK);
    pthread_attr_t attr;assert(!pthread_attr_init(&attr)&&!pthread_attr_setguardsize(&attr,0)&&!pthread_attr_setstack(&attr,stack_base,STACK));pthread_t t;assert(!pthread_create(&t,&attr,worker,NULL));assert(!pthread_join(t,NULL)&&!pthread_attr_destroy(&attr));
    printf("{\"status\":\"PASS\",\"actual_native_calls\":%"PRIu64",\"actual_stack_bytes\":%u,\"caller_reserve_bytes_verified\":%u,\"actual_guard_faults\":2,\"read_only_corpus\":true}\n",calls,STACK,RESERVE);
    assert(!munmap(mapping,STACK+2*page)&&!munmap((void*)corpus,bytes)&&!dlclose(lib));return 0;
}

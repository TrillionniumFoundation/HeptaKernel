/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#define STACK 16384
#define RESERVE 4096
#define BAD (UINT64_C(1)<<63)
typedef uint64_t(*len_fn)(const void*,uint64_t);
typedef uint64_t(*search_fn)(const void*,uint64_t,uint64_t);
static len_fn length;static search_fn bounded,first,last;static unsigned char *sb,*dst;static unsigned calls;
static void fault(const volatile unsigned char*p){pid_t c=fork();assert(c>=0);if(c==0){volatile unsigned char x=*p;(void)x;_exit(1);}int st;assert(waitpid(c,&st,0)==c&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static void *worker(void*u){(void)u;pthread_attr_t a;assert(!pthread_getattr_np(pthread_self(),&a));void *p;size_t n;assert(!pthread_attr_getstack(&a,&p,&n)&&p==sb&&n==STACK);assert(!pthread_attr_destroy(&a));volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*7+1);
unsigned lengths[]={0,1,3,4,7,8,4095};
for(unsigned i=0;i<sizeof(lengths)/sizeof(lengths[0]);i++){unsigned n=lengths[i];const unsigned char *q=dst+4095-n;assert(length(q,n+1)==n);assert(bounded(q,n+1,n)==n);assert(first(q,n+1,0)==n);assert(last(q,n+1,0)==n);calls+=4;}
assert(length(dst,4095)==BAD);assert(first(dst,4095,0)==BAD);assert(last(dst,4095,0)==BAD);assert(bounded(dst,4095,4095)==4095);calls+=4;
assert(bounded(dst+4095,1,2)==BAD);assert(bounded(dst+4096,0,0)==0);assert(length(dst+4096,0)==BAD);calls+=3;
assert(first(dst,4096,'a')==0&&last(dst,4096,'a')==4094);calls+=2;
for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*7+1));return 0;}
int main(int argc,char **argv){assert(argc==2);long pg=sysconf(_SC_PAGESIZE);assert(pg==4096);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);length=(len_fn)dlsym(l,"native_linux_strlen_v1");bounded=(search_fn)dlsym(l,"native_linux_strnlen_v1");first=(search_fn)dlsym(l,"native_linux_strchr_v1");last=(search_fn)dlsym(l,"native_linux_strrchr_v1");assert(length&&bounded&&first&&last);
unsigned char*s=mmap(0,STACK+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(s!=MAP_FAILED&&b!=MAP_FAILED);sb=s+pg;dst=b+pg;assert(!mprotect(sb,STACK,PROT_READ|PROT_WRITE)&&!mprotect(dst,pg,PROT_READ|PROT_WRITE));memset(dst,'a',pg);dst[4095]=0;assert(!mprotect(dst,pg,PROT_READ));fault(s);fault(s+pg+STACK);fault(b+2*pg);pthread_attr_t x;assert(!pthread_attr_init(&x)&&!pthread_attr_setguardsize(&x,0)&&!pthread_attr_setstack(&x,sb,STACK));pthread_t t;assert(!pthread_create(&t,&x,worker,0));assert(!pthread_join(t,0)&&!pthread_attr_destroy(&x));assert(dst[4095]==0);for(unsigned i=0;i<4095;i++)assert(dst[i]=='a');printf("{\"status\":\"PASS\",\"actual_calls\":%u,\"stack_bytes\":16384,\"reserve_bytes\":4096,\"guard_faults\":3}\n",calls);assert(calls==37&&!munmap(s,STACK+2*pg)&&!munmap(b,3*pg)&&!dlclose(l));return 0;}

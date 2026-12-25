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
typedef uint64_t(*fn)(void*,uint64_t,uint64_t,uint64_t,uint64_t);
static fn entry;static unsigned char *sb,*dst;static unsigned calls;
static void fault(const volatile unsigned char*p){pid_t c=fork();assert(c>=0);if(c==0){volatile unsigned char x=*p;(void)x;_exit(1);}int st;assert(waitpid(c,&st,0)==c&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static void *worker(void*u){(void)u;pthread_attr_t a;assert(!pthread_getattr_np(pthread_self(),&a));void *p;size_t n;assert(!pthread_attr_getstack(&a,&p,&n)&&p==sb&&n==STACK);assert(!pthread_attr_destroy(&a));volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*7+1);
memset(dst,0x91,16);assert(entry(dst+8,8,UINT64_C(0x1122334455667788),2,32)==0);assert(!memcmp(dst+8,"\x55\x66\x77\x88\x55\x66\x77\x88",8));for(unsigned i=0;i<8;i++)assert(dst[i]==0x91);calls++;
memset(dst,0x91,16);assert(entry(dst,16,UINT64_C(0x1122334455667788),2,64)==0);assert(!memcmp(dst,"\x11\x22\x33\x44\x55\x66\x77\x88\x11\x22\x33\x44\x55\x66\x77\x88",16));calls++;
assert(entry(dst+16,0,7,0,32)==0);assert(entry(dst+16,0,7,0,64)==0);calls+=2;
memset(dst,0x91,16);assert(entry(dst+8,8,7,2,64)==BAD);assert(entry(dst,16,7,1,0)==BAD);assert(entry(dst+16,65537,7,0,32)==BAD);assert(entry(dst,16,7,16385,32)==BAD);for(unsigned i=0;i<16;i++)assert(dst[i]==0x91);calls+=4;
for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*7+1));return 0;}
int main(int argc,char **argv){assert(argc==2);long pg=sysconf(_SC_PAGESIZE);assert(pg==4096);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);entry=(fn)dlsym(l,"native_linux_memset_l_be_values_v1");assert(entry);
unsigned char*s=mmap(0,STACK+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(s!=MAP_FAILED&&b!=MAP_FAILED);sb=s+pg;dst=b+2*pg-16;assert(!mprotect(sb,STACK,PROT_READ|PROT_WRITE)&&!mprotect(b+pg,pg,PROT_READ|PROT_WRITE));memset(b+pg,0x91,pg);fault(s);fault(s+pg+STACK);fault(b+2*pg);pthread_attr_t x;assert(!pthread_attr_init(&x)&&!pthread_attr_setguardsize(&x,0)&&!pthread_attr_setstack(&x,sb,STACK));pthread_t t;assert(!pthread_create(&t,&x,worker,0));assert(!pthread_join(t,0)&&!pthread_attr_destroy(&x));for(unsigned char*p=b+pg;p<dst;p++)assert(*p==0x91);printf("{\"status\":\"PASS\",\"actual_calls\":%u,\"stack_bytes\":16384,\"reserve_bytes\":4096,\"guard_faults\":3}\n",calls);assert(calls==8&&!munmap(s,STACK+2*pg)&&!munmap(b,3*pg)&&!dlclose(l));return 0;}

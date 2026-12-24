/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#define STACK 16384
#define RESERVE 4096
#define BAD (UINT64_C(1)<<63)
typedef uint64_t(*fn)(void*,uint64_t,const void*,uint64_t,uint64_t);
static fn entry;static unsigned char *sb,*src,*dst;static unsigned calls;
static void fault(const volatile unsigned char*p){pid_t c=fork();assert(c>=0);if(c==0){volatile unsigned char v=*p;(void)v;_exit(1);}int st;assert(waitpid(c,&st,0)==c&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static void *worker(void*u){(void)u;pthread_attr_t a;assert(!pthread_getattr_np(pthread_self(),&a));void *p;size_t n;assert(!pthread_attr_getstack(&a,&p,&n)&&p==sb&&n==STACK);assert(!pthread_attr_destroy(&a));volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*7+1);
static const unsigned char be[]={3,2,1,0,5,4,7,6,8,9,10,11,12,13,14,15};
for(unsigned m=0;m<2;m++){memset(dst,0x91,16);assert(entry(dst,16,src,16,m)==0);for(unsigned i=0;i<16;i++)assert(dst[i]==(m?be[i]:i));calls++;}
for(unsigned mode=0;mode<3;mode++){memset(dst,0x91,16);uint64_t nout=mode==0?15:16, nin=mode==1?15:16, m=mode==2?2:0;assert(entry(dst,nout,src,nin,m)==BAD);for(unsigned i=0;i<16;i++)assert(dst[i]==0x91);calls++;}
for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*7+1));return 0;}
int main(int argc,char**argv){assert(argc==2);long pg=sysconf(_SC_PAGESIZE);assert(pg==4096);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);entry=(fn)dlsym(l,"native_linux_uuid_init_fields_values_v1");assert(entry);
unsigned char *s=mmap(0,STACK+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(s!=MAP_FAILED&&a!=MAP_FAILED&&b!=MAP_FAILED);sb=s+pg;src=a+2*pg-16;dst=b+2*pg-16;assert(!mprotect(sb,STACK,PROT_READ|PROT_WRITE)&&!mprotect(a+pg,pg,PROT_READ|PROT_WRITE)&&!mprotect(b+pg,pg,PROT_READ|PROT_WRITE));for(unsigned i=0;i<16;i++)src[i]=i;assert(!mprotect(a+pg,pg,PROT_READ));memset(b+pg,0x91,pg);fault(s);fault(s+pg+STACK);pthread_attr_t x;assert(!pthread_attr_init(&x)&&!pthread_attr_setguardsize(&x,0)&&!pthread_attr_setstack(&x,sb,STACK));pthread_t t;assert(!pthread_create(&t,&x,worker,0));assert(!pthread_join(t,0)&&!pthread_attr_destroy(&x));for(unsigned char*p=b+pg;p<dst;p++)assert(*p==0x91);printf("{\"status\":\"PASS\",\"actual_calls\":%u,\"stack_bytes\":16384,\"reserve_bytes\":4096,\"guard_faults\":2}\n",calls);assert(calls==5&&!munmap(s,STACK+2*pg)&&!munmap(a,3*pg)&&!munmap(b,3*pg)&&!dlclose(l));return 0;}

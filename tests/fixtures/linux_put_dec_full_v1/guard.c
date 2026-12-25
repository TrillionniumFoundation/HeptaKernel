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
typedef uint64_t(*fn)(void*,uint64_t,uint64_t,uint64_t);
typedef uint64_t(*helper_t)(void*,uint64_t,uint64_t);
static fn entry;static helper_t helper;static unsigned char *sb,*dst;static unsigned calls;
static void fault(const volatile unsigned char*p){pid_t c=fork();assert(c>=0);if(c==0){volatile unsigned char v=*p;(void)v;_exit(1);}int st;assert(waitpid(c,&st,0)==c&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static void *worker(void*u){(void)u;pthread_attr_t a;assert(!pthread_getattr_np(pthread_self(),&a));void *p;size_t n;assert(!pthread_attr_getstack(&a,&p,&n)&&p==sb&&n==STACK);assert(!pthread_attr_destroy(&a));volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*7+1);
struct row {unsigned cap,width,logical,bytes;uint64_t value;const char *expected;};
static const struct row rows[]={{2,32,1,2,0,"00"},{10,64,9,10,100000000,"0000000010"},{12,32,9,12,100000000,"000000001000"},{20,64,20,20,UINT64_MAX,"51615590737044764481"},{20,32,20,20,UINT64_MAX,"51615590737044764481"}};
for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){struct row r=rows[i];memset(dst,0x91,32);unsigned char *d=dst+32-r.cap;assert(entry(d,r.cap,r.value,r.width)==r.logical);for(unsigned j=0;j<r.bytes;j++)assert(d[j]==r.expected[j]);for(unsigned char*q=dst;q<d;q++)assert(*q==0x91);calls++;}
memset(dst,0x91,32);assert(helper(dst+28,4,1125520955)==112552);assert(!memcmp(dst+28,"5590",4));for(unsigned i=0;i<28;i++)assert(dst[i]==0x91);calls++;
memset(dst,0x91,32);assert(helper(dst+29,3,1125520955)==BAD);assert(helper(dst+28,4,1125520956)==BAD);assert(entry(dst+21,11,100000000,32)==BAD);assert(entry(dst+13,19,UINT64_MAX,64)==BAD);for(unsigned i=0;i<32;i++)assert(dst[i]==0x91);calls+=4;
for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*7+1));return 0;}
int main(int argc,char**argv){assert(argc==2);long pg=sysconf(_SC_PAGESIZE);assert(pg==4096);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);entry=(fn)dlsym(l,"native_linux_put_dec_full_values_v1");assert(entry);helper=(helper_t)dlsym(l,"native_linux_put_dec_helper4_values_v1");assert(helper);
unsigned char *s=mmap(0,STACK+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(s!=MAP_FAILED&&b!=MAP_FAILED);sb=s+pg;dst=b+2*pg-32;assert(!mprotect(sb,STACK,PROT_READ|PROT_WRITE)&&!mprotect(b+pg,pg,PROT_READ|PROT_WRITE));memset(b+pg,0x91,pg);fault(s);fault(s+pg+STACK);pthread_attr_t x;assert(!pthread_attr_init(&x)&&!pthread_attr_setguardsize(&x,0)&&!pthread_attr_setstack(&x,sb,STACK));pthread_t t;assert(!pthread_create(&t,&x,worker,0));assert(!pthread_join(t,0)&&!pthread_attr_destroy(&x));for(unsigned char*p=b+pg;p<dst;p++)assert(*p==0x91);printf("{\"status\":\"PASS\",\"actual_calls\":%u,\"stack_bytes\":16384,\"reserve_bytes\":4096,\"guard_faults\":2}\n",calls);assert(calls==10&&!munmap(s,STACK+2*pg)&&!munmap(b,3*pg)&&!dlclose(l));return 0;}

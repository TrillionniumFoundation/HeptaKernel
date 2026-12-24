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
typedef uint64_t(*fn)(const void*,uint64_t,const void*,uint64_t);
struct testcase{const char*a,*b;size_t na,nb;uint64_t has,starts;};
static const struct testcase cases[]={{"", "",0,1,0,1},{"ab","ab",2,3,2,1},{"a","ab",2,3,0,0},{"b","ab",1,3,0,0},{"a","ab",1,3,BAD,BAD},{"ab","ab",2,2,BAD,BAD}};
static fn has,starts;static unsigned char *sb,*ap,*bp;static unsigned index0;
static void fail(const volatile unsigned char*p){pid_t c=fork();assert(c>=0);if(c==0){volatile unsigned char x=*p;(void)x;_exit(1);}int st;assert(waitpid(c,&st,0)==c&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static void *worker(void*u){(void)u;pthread_attr_t a;assert(!pthread_getattr_np(pthread_self(),&a));void*p;size_t n;assert(!pthread_attr_getstack(&a,&p,&n)&&p==sb&&n==STACK);assert(!pthread_attr_destroy(&a));volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*7+3);const struct testcase*r=&cases[index0];assert(has(ap,r->na,bp,r->nb)==r->has&&starts(ap,r->na,bp,r->nb)==r->starts);for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*7+3));return 0;}
int main(int argc,char**argv){assert(argc==3);index0=strtoul(argv[2],0,10);assert(index0<sizeof(cases)/sizeof(cases[0]));const struct testcase*r=&cases[index0];long pg=sysconf(_SC_PAGESIZE);assert(pg==4096);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);has=(fn)dlsym(l,"native_linux_str_has_prefix_v1");starts=(fn)dlsym(l,"native_linux_strstarts_v1");assert(has&&starts);
unsigned char *s=mmap(0,STACK+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(s!=MAP_FAILED&&a!=MAP_FAILED&&b!=MAP_FAILED);sb=s+pg;assert(!mprotect(sb,STACK,PROT_READ|PROT_WRITE)&&!mprotect(a+pg,pg,PROT_READ|PROT_WRITE)&&!mprotect(b+pg,pg,PROT_READ|PROT_WRITE));ap=a+2*pg-r->na;bp=b+2*pg-r->nb;if(r->na)memcpy(ap,r->a,r->na);if(r->nb)memcpy(bp,r->b,r->nb);assert(!mprotect(a+pg,pg,PROT_READ)&&!mprotect(b+pg,pg,PROT_READ));fail(s);fail(s+pg+STACK);pthread_attr_t attr;assert(!pthread_attr_init(&attr)&&!pthread_attr_setguardsize(&attr,0)&&!pthread_attr_setstack(&attr,sb,STACK));pthread_t t;assert(!pthread_create(&t,&attr,worker,0));assert(!pthread_join(t,0)&&!pthread_attr_destroy(&attr));printf("{\"status\":\"PASS\",\"case\":%u,\"actual_calls\":2,\"stack_bytes\":16384,\"reserve_bytes\":4096,\"guard_faults\":2}\n",index0);assert(!munmap(s,STACK+2*pg)&&!munmap(a,3*pg)&&!munmap(b,3*pg)&&!dlclose(l));return 0;}

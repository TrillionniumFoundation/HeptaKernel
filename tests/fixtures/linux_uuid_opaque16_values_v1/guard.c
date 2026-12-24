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
typedef uint64_t(*eqfn)(const void*,uint64_t,const void*,uint64_t);
typedef uint64_t(*copyfn)(void*,uint64_t,const void*,uint64_t);
typedef uint64_t(*nullfn)(const void*,uint64_t);
static eqfn eq;static copyfn cp;static nullfn isnull;static unsigned char *sb,*a,*b,*out;static unsigned id;
static void fault(const volatile unsigned char*p){pid_t c=fork();assert(c>=0);if(c==0){volatile unsigned char v=*p;(void)v;_exit(1);}int st;assert(waitpid(c,&st,0)==c&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static void *worker(void*v){(void)v;pthread_attr_t x;assert(!pthread_getattr_np(pthread_self(),&x));void *p;size_t n;assert(!pthread_attr_getstack(&x,&p,&n)&&p==sb&&n==STACK);assert(!pthread_attr_destroy(&x));volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*9+1);
if(id==0){assert(eq(a,16,b,16)==1&&isnull(a,16)==1&&cp(out,16,a,16)==0&&!memcmp(out,a,16));}
else if(id==1){assert(eq(a,16,b,16)==0&&isnull(a,16)==0&&cp(out,16,a,16)==0&&!memcmp(out,a,16));}
else {assert(eq(a+1,15,b,16)==BAD&&isnull(a+1,15)==BAD&&cp(out,16,a+1,15)==BAD);for(unsigned i=0;i<16;i++)assert(out[i]==0x91);}
for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*9+1));return 0;}
int main(int argc,char**argv){assert(argc==3);id=strtoul(argv[2],0,10);assert(id<3);long pg=sysconf(_SC_PAGESIZE);assert(pg==4096);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);eq=(eqfn)dlsym(l,"native_linux_uuid_opaque16_equal_v1");cp=(copyfn)dlsym(l,"native_linux_uuid_opaque16_copy_v1");isnull=(nullfn)dlsym(l,"native_linux_uuid_opaque16_is_null_v1");assert(eq&&cp&&isnull);
unsigned char *s=mmap(0,STACK+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*aa=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*bb=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*oo=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(s!=MAP_FAILED&&aa!=MAP_FAILED&&bb!=MAP_FAILED&&oo!=MAP_FAILED);sb=s+pg;assert(!mprotect(sb,STACK,PROT_READ|PROT_WRITE)&&!mprotect(aa+pg,pg,PROT_READ|PROT_WRITE)&&!mprotect(bb+pg,pg,PROT_READ|PROT_WRITE)&&!mprotect(oo+pg,pg,PROT_READ|PROT_WRITE));a=aa+2*pg-16;b=bb+2*pg-16;out=oo+2*pg-16;memset(a,0,16);memset(b,0,16);if(id==1)a[15]=0x80;memset(oo+pg,0x91,pg);assert(!mprotect(aa+pg,pg,PROT_READ)&&!mprotect(bb+pg,pg,PROT_READ));fault(s);fault(s+pg+STACK);pthread_attr_t x;assert(!pthread_attr_init(&x)&&!pthread_attr_setguardsize(&x,0)&&!pthread_attr_setstack(&x,sb,STACK));pthread_t t;assert(!pthread_create(&t,&x,worker,0));assert(!pthread_join(t,0)&&!pthread_attr_destroy(&x));for(unsigned char*p=oo+pg;p<out;p++)assert(*p==0x91);printf("{\"status\":\"PASS\",\"case\":%u,\"actual_calls\":3,\"stack_bytes\":16384,\"reserve_bytes\":4096,\"guard_faults\":2}\n",id);assert(!munmap(s,STACK+2*pg)&&!munmap(aa,3*pg)&&!munmap(bb,3*pg)&&!munmap(oo,3*pg)&&!dlclose(l));return 0;}

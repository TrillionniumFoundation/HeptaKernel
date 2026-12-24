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
typedef uint64_t(*fn)(void*,uint64_t,void*,uint64_t,uint64_t,uint64_t);
static fn entries[2];static unsigned char *sb,*out,*scratch;static unsigned calls;
static void fault(const volatile unsigned char*p){pid_t c=fork();assert(c>=0);if(c==0){volatile unsigned char x=*p;(void)x;_exit(1);}int st;assert(waitpid(c,&st,0)==c&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static uint64_t limits(unsigned s,unsigned w){return s|((uint64_t)w<<32);}
static void *worker(void*u){(void)u;pthread_attr_t a;assert(!pthread_getattr_np(pthread_self(),&a));void *p;size_t n;assert(!pthread_attr_getstack(&a,&p,&n)&&p==sb&&n==STACK);assert(!pthread_attr_destroy(&a));volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*7+1);
for(unsigned m=0;m<2;m++){
 fn f=entries[m];
 memset(out,0x91,24);memset(scratch,0x82,24);
 assert(f(out,24,scratch,24,UINT64_MAX,limits(24,24))==24);assert(!memcmp(out,"    18446744073709551615",24));assert(!memcmp(scratch,"51615590737044764481",20));for(unsigned i=20;i<24;i++)assert(scratch[i]==0x82);calls++;
 memset(out,0x91,24);memset(scratch,0x82,24);
 assert(f(out+15,9,scratch,24,100000000,limits(9,9))==9);assert(!memcmp(out+15,"100000000",9));assert(!memcmp(scratch,m?"0000000010":"000000001000",m?10:12));for(unsigned i=m?10:12;i<24;i++)assert(scratch[i]==0x82);calls++;
 memset(out,0x91,24);memset(scratch,0x82,24);
 assert(f(out+24,0,scratch,24,3,limits((unsigned)-1,64))==0);assert(scratch[0]=='3');for(unsigned i=1;i<24;i++)assert(scratch[i]==0x82);for(unsigned i=0;i<24;i++)assert(out[i]==0x91);calls++;
 memset(out,0x91,24);memset(scratch,0x82,24);
 assert(f(out+22,2,scratch,24,123,limits(4,0))==BAD);assert(f(out,24,scratch+1,23,123,limits(4,0))==BAD);for(unsigned i=0;i<24;i++)assert(scratch[i]==0x82&&out[i]==0x91);calls+=2;
}
for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*7+1));return 0;}
int main(int argc,char **argv){assert(argc==2);long pg=sysconf(_SC_PAGESIZE);assert(pg==4096);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);entries[0]=(fn)dlsym(l,"native_linux_num_to_str_scratch32_values_v1");entries[1]=(fn)dlsym(l,"native_linux_num_to_str_scratch64_values_v1");assert(entries[0]&&entries[1]);
unsigned char*s=mmap(0,STACK+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(s!=MAP_FAILED&&a!=MAP_FAILED&&b!=MAP_FAILED);
sb=s+pg;out=a+2*pg-24;scratch=b+2*pg-24;assert(!mprotect(sb,STACK,PROT_READ|PROT_WRITE)&&!mprotect(a+pg,pg,PROT_READ|PROT_WRITE)&&!mprotect(b+pg,pg,PROT_READ|PROT_WRITE));
memset(a+pg,0x91,pg);memset(b+pg,0x82,pg);fault(s);fault(s+pg+STACK);fault(a+2*pg);fault(b+2*pg);pthread_attr_t x;assert(!pthread_attr_init(&x)&&!pthread_attr_setguardsize(&x,0)&&!pthread_attr_setstack(&x,sb,STACK));pthread_t t;assert(!pthread_create(&t,&x,worker,0));assert(!pthread_join(t,0)&&!pthread_attr_destroy(&x));for(unsigned char*p=a+pg;p<out;p++)assert(*p==0x91);for(unsigned char*p=b+pg;p<scratch;p++)assert(*p==0x82);printf("{\"status\":\"PASS\",\"actual_calls\":%u,\"stack_bytes\":16384,\"reserve_bytes\":4096,\"guard_faults\":4}\n",calls);assert(calls==10&&!munmap(s,STACK+2*pg)&&!munmap(a,3*pg)&&!munmap(b,3*pg)&&!dlclose(l));return 0;}

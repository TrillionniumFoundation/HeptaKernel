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
#define BAD (UINT64_C(1)<<63)
typedef uint64_t(*cmp_fn)(const void*,uint64_t,const void*,uint64_t,uint64_t);
static cmp_fn compare;static unsigned char *stack,*a,*b;static unsigned calls;
static void fault(const volatile unsigned char*p){pid_t c=fork();assert(c>=0);if(!c){volatile unsigned char x=*p;(void)x;_exit(1);}int st;assert(waitpid(c,&st,0)==c&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static void *worker(void *u){(void)u;pthread_attr_t t;void *p;size_t n;assert(!pthread_getattr_np(pthread_self(),&t)&&!pthread_attr_getstack(&t,&p,&n)&&p==stack&&n==STACK&&!pthread_attr_destroy(&t));volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i*7+1);
unsigned lengths[]={0,1,3,4,5,7,8,9,15,16,17,63,64,65,4095,4096};
for(unsigned i=0;i<sizeof(lengths)/sizeof(lengths[0]);i++){n=lengths[i];assert(compare(a+4096-n,n,a+4096-n,n,n)==0);calls++;if(n){assert(compare(a+4096-n,n,b+4096-n,n,n)==1);assert(compare(b+4096-n,n,a+4096-n,n,n)==UINT64_MAX);calls+=2;}}
assert(compare(a+4096,0,b+4096,0,0)==0);assert(compare(a+4096,0,b+4096,1,1)==BAD);assert(compare(a+4096,1,b+4096,0,1)==BAD);calls+=3;
for(unsigned i=0;i<4096;i++)assert(reserve[i]==(unsigned char)(i*7+1));return 0;}
int main(int argc,char**argv){assert(argc==2&&sysconf(_SC_PAGESIZE)==4096);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);compare=(cmp_fn)dlsym(l,"native_linux_bcmp_v1");assert(compare);
unsigned char*m=mmap(0,STACK+8192,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*x=mmap(0,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*y=mmap(0,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(m!=MAP_FAILED&&x!=MAP_FAILED&&y!=MAP_FAILED);stack=m+4096;a=x+4096;b=y+4096;
assert(!mprotect(stack,STACK,PROT_READ|PROT_WRITE)&&!mprotect(a,4096,PROT_READ|PROT_WRITE)&&!mprotect(b,4096,PROT_READ|PROT_WRITE));memset(a,'z',4096);memset(b,'z',4096);b[4095]='y';assert(!mprotect(a,4096,PROT_READ)&&!mprotect(b,4096,PROT_READ));
fault(m);fault(m+4096+STACK);fault(x);fault(x+8192);fault(y);fault(y+8192);
pthread_attr_t z;pthread_t w;assert(!pthread_attr_init(&z)&&!pthread_attr_setguardsize(&z,0)&&!pthread_attr_setstack(&z,stack,STACK)&&!pthread_create(&w,&z,worker,0)&&!pthread_join(w,0)&&!pthread_attr_destroy(&z));assert(calls==49);printf("{\"status\":\"PASS\",\"calls\":%u,\"faults\":6,\"stack\":16384,\"reserve\":4096}\n",calls);assert(!dlclose(l)&&!munmap(x,12288)&&!munmap(y,12288)&&!munmap(m,STACK+8192));return 0;}

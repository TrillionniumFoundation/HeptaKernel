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
typedef uint64_t(*fn)(void*,uint64_t,uint64_t,uint64_t);
static fn entry;
static unsigned char *stack_base,*out_end;
static const char *pairs[][2]={{"deassert","assert"},{"disable","enable"},{"disabled","enabled"},{"lo","hi"},{"low","high"},{"output","input"},{"off","on"},{"write","read"},{"false","true"},{"down","up"},{"no","yes"}};
static unsigned calls;
static void fault(const volatile unsigned char*p){pid_t id=fork();assert(id>=0);if(id==0){volatile unsigned char x=*p;(void)x;_exit(1);}int st;assert(waitpid(id,&st,0)==id&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static void *worker(void*p){(void)p;pthread_attr_t attr;assert(!pthread_getattr_np(pthread_self(),&attr));void*b;size_t n;assert(!pthread_attr_getstack(&attr,&b,&n)&&b==stack_base&&n==STACK);assert(!pthread_attr_destroy(&attr));volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*5+3);static const uint64_t values[]={0,1,UINT64_MAX};
for(unsigned i=0;i<23;i++)for(unsigned j=0;j<3;j++){uint64_t v=values[j];const char*want=i==22?(v==1?"":"s"):pairs[i/2][(v!=0)^(i&1)];size_t n=strlen(want);unsigned char*o=out_end-(n+1);memset(out_end-16,0x91,16);assert(entry(o,n+1,i,v)==n&&!memcmp(o,want,n+1));for(unsigned char*k=out_end-16;k<o;k++)assert(*k==0x91);calls++;
memset(out_end-16,0x91,16);o=out_end-n;assert(entry(o,n,i,v)==(UINT64_C(1)<<63));for(unsigned char*k=out_end-16;k<out_end;k++)assert(*k==0x91);calls++;}
for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*5+3));return 0;}
int main(int argc,char**argv){assert(argc==2);long pg=sysconf(_SC_PAGESIZE);assert(pg==4096);void*lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);entry=(fn)dlsym(lib,"native_linux_string_choices_literal_v1");assert(entry);unsigned char *stack=mmap(0,STACK+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*out=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(stack!=MAP_FAILED&&out!=MAP_FAILED);stack_base=stack+pg;out_end=out+2*pg;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE)&&!mprotect(out+pg,pg,PROT_READ|PROT_WRITE));fault(stack);fault(stack+pg+STACK);pthread_attr_t attr;assert(!pthread_attr_init(&attr)&&!pthread_attr_setguardsize(&attr,0)&&!pthread_attr_setstack(&attr,stack_base,STACK));pthread_t t;assert(!pthread_create(&t,&attr,worker,0));assert(!pthread_join(t,0)&&!pthread_attr_destroy(&attr));assert(calls==138);printf("{\"status\":\"PASS\",\"actual_calls\":%u,\"stack_bytes\":16384,\"reserve_bytes\":4096,\"guard_faults\":2}\n",calls);assert(!munmap(stack,STACK+2*pg)&&!munmap(out,3*pg)&&!dlclose(lib));return 0;}

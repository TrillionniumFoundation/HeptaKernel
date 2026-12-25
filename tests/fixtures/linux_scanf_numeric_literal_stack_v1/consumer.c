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
typedef uint64_t(*fn)(const void*,uint64_t,void*,uint64_t,uint64_t,uint64_t);
struct row{const char*input;uint64_t mode,width,ret,value;};
static const struct row cases[]={
 {"123!",0,0,4,123},
 {"\t-17rest",1,0,5,UINT64_MAX-16},
 {"0xA7",2,1,2,0},
 {"0xA7",2,2,3,0},
 {"0109",3,0,4,8},
 {"-0xA7",4,0,6,UINT64_MAX-166},
 {"-1 1",1,1,0,0},
 {"18446744073709551616",0,0,21,UINT64_MAX},
 {" ",0,0,0,0},
};
static fn entry;
static unsigned char *base,*input,*output;
static size_t n,case_id;
static void fault(const volatile unsigned char*p){pid_t c=fork();assert(c>=0);if(c==0){volatile unsigned char x=*p;(void)x;_exit(1);}int st;assert(waitpid(c,&st,0)==c&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static void *worker(void*u){(void)u;pthread_attr_t a;assert(!pthread_getattr_np(pthread_self(),&a));void*p;size_t size;assert(!pthread_attr_getstack(&a,&p,&size)&&p==base&&size==STACK);assert(!pthread_attr_destroy(&a));volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*13+7);
const struct row*r=&cases[case_id];assert(entry(input,n,output,8,r->mode,r->width)==r->ret);uint64_t v;memcpy(&v,output,8);assert(v==(r->ret?r->value:0xa5a5a5a5a5a5a5a5ULL));for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*13+7));return 0;}
int main(int argc,char**argv){assert(argc==3);case_id=strtoul(argv[2],0,10);assert(case_id<sizeof(cases)/sizeof(cases[0]));long pg=sysconf(_SC_PAGESIZE);assert(pg==4096);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);entry=(fn)dlsym(l,"native_linux_scanf_numeric_literal_values_v1");assert(entry);
unsigned char *s=mmap(0,STACK+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*i=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*o=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(s!=MAP_FAILED&&i!=MAP_FAILED&&o!=MAP_FAILED);base=s+pg;assert(!mprotect(base,STACK,PROT_READ|PROT_WRITE)&&!mprotect(i+pg,pg,PROT_READ|PROT_WRITE)&&!mprotect(o+pg,pg,PROT_READ|PROT_WRITE));n=strlen(cases[case_id].input)+1;input=i+2*pg-n;output=o+2*pg-8;memcpy(input,cases[case_id].input,n);memset(o+pg,0xa5,pg);assert(!mprotect(i+pg,pg,PROT_READ));fault(s);fault(s+pg+STACK);
pthread_attr_t a;assert(!pthread_attr_init(&a)&&!pthread_attr_setguardsize(&a,0)&&!pthread_attr_setstack(&a,base,STACK));pthread_t t;assert(!pthread_create(&t,&a,worker,0));assert(!pthread_join(t,0)&&!pthread_attr_destroy(&a));for(unsigned char*p=o+pg;p<output;p++)assert(*p==0xa5);
printf("{\"status\":\"PASS\",\"case\":%zu,\"actual_stack_bytes\":%d,\"caller_reserve_bytes_verified\":%d,\"actual_guard_faults\":2}\n",case_id,STACK,RESERVE);assert(!munmap(s,STACK+2*pg)&&!munmap(i,3*pg)&&!munmap(o,3*pg)&&!dlclose(l));return 0;}

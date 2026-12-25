/* SPDX-License-Identifier: GPL-2.0-only
 * Ordinary supplied key/payload arrays in local guarded memory only.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <inttypes.h>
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
typedef uint64_t (*entry_fn)(void *,uint64_t,void *,uint64_t,uint64_t);
struct buffer {unsigned char *mapping,*start,*ptr;size_t extent,room;};
static entry_fn entry;
static struct buffer data,scratch;
static size_t count;
static void *stack_base;
static unsigned char expected[65536];
static unsigned long page;
static struct buffer guarded(size_t n,unsigned char init){
 struct buffer b={0};b.extent=n;b.room=(n+page-1)/page*page;if(!b.room)b.room=page;
 b.mapping=mmap(0,b.room+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(b.mapping!=MAP_FAILED);b.start=b.mapping+page;assert(!mprotect(b.start,b.room,PROT_READ|PROT_WRITE));b.ptr=b.start+b.room-n;memset(b.start,0x91,b.room);if(n)memset(b.ptr,init,n);return b;
}
static void fault(const volatile unsigned char *p){
 pid_t child=fork();assert(child>=0);if(child==0){volatile unsigned char v=*p;(void)v;_exit(1);}int st;assert(waitpid(child,&st,0)==child&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);
}
static void check_prefix(const struct buffer*b){for(const unsigned char*p=b->start;p<b->ptr;p++)assert(*p==0x91);}
static int32_t key(size_t i){return (int32_t)((i*17+3)%31)-15;}
static uint32_t payload(size_t i){return (uint32_t)(i*0x12345)^0xdeadbeefU;}
static void set_record(unsigned char*p,size_t idx){int32_t k=key(idx);uint32_t v=payload(idx);memcpy(p,&k,4);memcpy(p+4,&v,4);}
static void *worker(void *unused){
 (void)unused;pthread_attr_t attr;assert(!pthread_getattr_np(pthread_self(),&attr));void*base;size_t length;assert(!pthread_attr_getstack(&attr,&base,&length)&&base==stack_base&&length==STACK);assert(!pthread_attr_destroy(&attr));
 volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*13+7);
 assert(entry(data.ptr,data.extent,scratch.ptr,scratch.extent,count)==0);
 if(count){assert(!memcmp(data.ptr,expected,8*count));if(count>1)assert(!memcmp(scratch.ptr,expected,8*count));}
 check_prefix(&data);check_prefix(&scratch);
 for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*13+7));
 return NULL;
}
int main(int argc,char **argv){
 assert(argc==3);count=strtoul(argv[2],0,10);assert(count<=8192);page=sysconf(_SC_PAGESIZE);assert(page==4096);
 void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);entry=(entry_fn)dlsym(lib,"native_linux_stable_index_sort_values_v1");assert(entry);
 data=guarded(count*8,0);scratch=guarded(count*8,0xa5);
 for(size_t i=0;i<count;i++)set_record(data.ptr+8*i,i);size_t out=0;
 for(int32_t k=-15;k<=15;k++)for(size_t i=0;i<count;i++)if(key(i)==k){set_record(expected+8*out,i);out++;}
 assert(out==count);
 unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);stack_base=mapping+page;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE));
 fault(mapping);fault(mapping+page+STACK);pthread_attr_t attr;assert(!pthread_attr_init(&attr)&&!pthread_attr_setguardsize(&attr,0)&&!pthread_attr_setstack(&attr,stack_base,STACK));pthread_t t;assert(!pthread_create(&t,&attr,worker,NULL));assert(!pthread_join(t,NULL)&&!pthread_attr_destroy(&attr));
 printf("{\"status\":\"PASS\",\"count\":%zu,\"actual_native_calls\":1,\"actual_stack_bytes\":%d,\"caller_reserve_bytes_verified\":%d,\"actual_guard_faults\":2}\n",count,STACK,RESERVE);
 assert(!munmap(mapping,STACK+2*page)&&!munmap(data.mapping,data.room+2*page)&&!munmap(scratch.mapping,scratch.room+2*page)&&!dlclose(lib));return 0;
}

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
#define SIZE 262144
#define BAD (UINT64_C(1)<<63)
#define EINVAL_WORD (UINT64_MAX-21)
typedef uint64_t(*encode_fn)(void*,uint64_t,const void*,uint64_t,uint64_t);
typedef uint64_t(*decode_fn)(const void*,uint64_t,void*,uint64_t,const void*,uint64_t);
extern const unsigned char encode_begin[],encode_end[],decode_begin[],decode_end[];
__asm__(".section .rodata\n.global encode_begin\n.global encode_end\nencode_begin:\n.incbin \"encode.bin\"\nencode_end:\n.global decode_begin\n.global decode_end\ndecode_begin:\n.incbin \"decode.bin\"\ndecode_end:\n.previous\n");
static encode_fn enc;static decode_fn dec;static unsigned char *sb,*opage,*dst,*inp,*et,*dt;static unsigned calls;
static void fault(const volatile unsigned char*p){pid_t c=fork();assert(c>=0);if(c==0){volatile unsigned char x=*p;(void)x;_exit(1);}int st;assert(waitpid(c,&st,0)==c&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV);}
static void *worker(void*u){(void)u;pthread_attr_t a;assert(!pthread_getattr_np(pthread_self(),&a));void *p;size_t n;assert(!pthread_attr_getstack(&a,&p,&n)&&p==sb&&n==STACK);assert(!pthread_attr_destroy(&a));volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*7+1);
memset(dst,0x91,2);assert(enc(dst,2,et,SIZE,0x3042)==2&&dst[0]==0x82&&dst[1]==0xa0);calls++;
memset(dst,0x91,2);assert(enc(dst,2,et,SIZE,0x41)==1&&dst[0]==0x41&&dst[1]==0x91);calls++;
memset(dst,0x91,2);assert(dec(inp,2,dst,2,dt,SIZE)==2&&dst[0]==0x42&&dst[1]==0x30);calls++;
memset(dst,0x91,2);assert(enc(dst,2,et,SIZE,0xffff)==EINVAL_WORD&&dst[0]==0&&dst[1]==0);calls++;
memset(dst,0x91,2);assert(!mprotect(opage,4096,PROT_READ));assert(enc(dst,2,et,SIZE,0x100)==EINVAL_WORD&&dst[0]==0x91&&dst[1]==0x91);assert(!mprotect(opage,4096,PROT_READ|PROT_WRITE));calls++;
assert(enc(dst,2,et,SIZE,65536)==BAD);assert(enc(dst,1,et,SIZE,0x3042)==BAD);assert(dec(inp,1,dst,2,dt,SIZE)==BAD);assert(dec(inp,2,dst,2,dt+SIZE,SIZE-1)==BAD);assert(dst[0]==0x91&&dst[1]==0x91);calls+=4;
for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*7+1));return 0;}
int main(int argc,char **argv){assert(argc==2);long pg=sysconf(_SC_PAGESIZE);assert(pg==4096);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);enc=(encode_fn)dlsym(l,"native_linux_nls_cp932_table2_encode_v1");dec=(decode_fn)dlsym(l,"native_linux_nls_cp932_table2_decode_v1");assert(enc&&dec);
unsigned char*s=mmap(0,STACK+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*o=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*i=mmap(0,3*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*e=mmap(0,SIZE+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*d=mmap(0,SIZE+2*pg,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
assert(s!=MAP_FAILED&&o!=MAP_FAILED&&i!=MAP_FAILED&&e!=MAP_FAILED&&d!=MAP_FAILED);sb=s+pg;opage=o+pg;dst=o+2*pg-2;inp=i+2*pg-2;et=e+pg;dt=d+pg;assert(!mprotect(sb,STACK,PROT_READ|PROT_WRITE)&&!mprotect(opage,pg,PROT_READ|PROT_WRITE)&&!mprotect(i+pg,pg,PROT_READ|PROT_WRITE)&&!mprotect(et,SIZE,PROT_READ|PROT_WRITE)&&!mprotect(dt,SIZE,PROT_READ|PROT_WRITE));
assert(encode_end-encode_begin==SIZE&&decode_end-decode_begin==SIZE);memcpy(et,encode_begin,SIZE);memcpy(dt,decode_begin,SIZE);assert(!mprotect(et,SIZE,PROT_READ)&&!mprotect(dt,SIZE,PROT_READ));inp[0]=0x82;inp[1]=0xa0;assert(!mprotect(i+pg,pg,PROT_READ));memset(opage,0x91,pg);fault(s);fault(s+pg+STACK);fault(o+2*pg);fault(i+2*pg);fault(et+SIZE);fault(dt+SIZE);pthread_attr_t x;assert(!pthread_attr_init(&x)&&!pthread_attr_setguardsize(&x,0)&&!pthread_attr_setstack(&x,sb,STACK));pthread_t t;assert(!pthread_create(&t,&x,worker,0));assert(!pthread_join(t,0)&&!pthread_attr_destroy(&x));for(unsigned char*p=opage;p<dst;p++)assert(*p==0x91);assert(!memcmp(et,encode_begin,SIZE)&&!memcmp(dt,decode_begin,SIZE));
printf("{\"status\":\"PASS\",\"actual_calls\":%u,\"stack_bytes\":16384,\"reserve_bytes\":4096,\"guard_faults\":6}\n",calls);assert(calls==9&&!munmap(s,STACK+2*pg)&&!munmap(o,3*pg)&&!munmap(i,3*pg)&&!munmap(e,SIZE+2*pg)&&!munmap(d,SIZE+2*pg)&&!dlclose(l));return 0;}

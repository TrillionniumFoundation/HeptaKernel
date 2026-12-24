// SPDX-License-Identifier: GPL-2.0-only
/* Exact ordinary copied numeric rows; actual user-space guarded pthread, not kernel qualification. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <pthread.h>
#include <unistd.h>
#include <stdlib.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <string.h>
extern uint64_t native_linux_polynomial_calc32_linked_v1(const unsigned char *,size_t,unsigned char *,size_t);
#define STACK 16384
#define RESERVE 4096
static const unsigned char *data;
static size_t length;
static void *stack_base;
static uint64_t calls,mismatch;
static unsigned char in[1100],before[1100];
static void *worker(void *unused){
    (void)unused;
    pthread_attr_t a;void *base;size_t stack_bytes;
    assert(!pthread_getattr_np(pthread_self(),&a)&&!pthread_attr_getstack(&a,&base,&stack_bytes));
    assert(base==stack_base&&stack_bytes==STACK&&!pthread_attr_destroy(&a));
    volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*7+11);
    size_t n=0;
    while(n<length){
        assert(length-n>=20);
        uint64_t il,status;int32_t value;
        memcpy(&il,data+n,8);memcpy(&status,data+n+8,8);memcpy(&value,data+n+16,4);
        n+=20;assert(il>=24&&il<=1032&&il<=length-n);
        unsigned skew=(unsigned)(calls%8);
        memset(in,0x71,sizeof in);memcpy(in+8+skew,data+n,(size_t)il);memcpy(before,in,sizeof in);
        unsigned char out[48],expected[48];
        memset(out,0x63,sizeof out);memcpy(expected,out,sizeof out);
        if(status==0)memcpy(expected+8+skew,&value,4);
        uint64_t actual=native_linux_polynomial_calc32_linked_v1(in+8+skew,(size_t)il,out+8+skew,4);
        mismatch+=(actual!=status)||(memcmp(in,before,sizeof in)!=0)||(memcmp(out,expected,sizeof out)!=0);
        calls++;n+=(size_t)il;
    }
    assert(n==length);
    for(unsigned k=0;k<8;k++)for(unsigned l=0;l<5;l++){
        const size_t il[8]={0,1,8,23,24,39,41,1033},ol[5]={0,1,3,5,8};
        memset(in,0,sizeof in);memcpy(before,in,sizeof in);
        unsigned char out[48],expected[48];memset(out,0x63,sizeof out);memcpy(expected,out,sizeof out);
        mismatch+=(native_linux_polynomial_calc32_linked_v1(in,il[k],out,ol[l])!=(uint64_t)-22)||(memcmp(out,expected,sizeof out)!=0)||(memcmp(in,before,sizeof in)!=0);
        calls++;
    }
    for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*7+11));
    return NULL;
}
static void fault(const volatile unsigned char *p){
    pid_t child=fork();assert(child>=0);if(!child){volatile unsigned char a=*p;(void)a;_exit(1);}
    int status;assert(waitpid(child,&status,0)==child&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGSEGV);
}
int main(int argc,char **argv){
    assert(argc==2);
    int fd=open(argv[1],O_RDONLY);assert(fd>=0);struct stat st;assert(!fstat(fd,&st)&&st.st_size>0);
    length=(size_t)st.st_size;data=mmap(NULL,length,PROT_READ,MAP_PRIVATE,fd,0);assert(data!=MAP_FAILED&&!close(fd));
    long page=sysconf(_SC_PAGESIZE);assert(page==4096);
    unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);
    stack_base=mapping+page;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE));fault(mapping);fault(mapping+page+STACK);
    pthread_attr_t a;pthread_t t;assert(!pthread_attr_init(&a)&&!pthread_attr_setguardsize(&a,0)&&!pthread_attr_setstack(&a,stack_base,STACK)&&!pthread_create(&t,&a,worker,NULL)&&!pthread_join(t,NULL)&&!pthread_attr_destroy(&a));
    printf("{\"calls\":%" PRIu64 ",\"mismatches\":%" PRIu64 ",\"stack_bytes\":%u,\"caller_reserve_verified\":%u,\"guard_faults\":2,\"read_only_corpus\":true}\n",calls,mismatch,STACK,RESERVE);
    assert(!munmap(mapping,STACK+2*page)&&!munmap((void *)data,length));return mismatch?1:0;
}

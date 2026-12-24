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
extern uint64_t native_linux_int_log_v1(const unsigned char *,size_t,unsigned char *,size_t);
extern uint32_t native_linux_intlog2_scalar_v1(uint32_t);
extern uint32_t native_linux_intlog10_scalar_v1(uint32_t);
#define STACK 16384
#define RESERVE 4096
static const unsigned char *data;
static size_t length;
static void *stack_base;
static uint64_t calls,mismatch;
static void *worker(void *unused){
    (void)unused;
    pthread_attr_t a;void *base;size_t stack_bytes;
    assert(!pthread_getattr_np(pthread_self(),&a)&&!pthread_attr_getstack(&a,&base,&stack_bytes));
    assert(base==stack_base&&stack_bytes==STACK&&!pthread_attr_destroy(&a));
    volatile unsigned char reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i*7+11);
    for(size_t n=0;n<length;n+=32){
        unsigned char in[48],out[48],before[48],expected[48];
        unsigned skew=(unsigned)((n/32)%8);
        memset(in,0x71,sizeof in);memcpy(in+8+skew,data+n,8);memcpy(before,in,sizeof in);
        memset(out,0x63,sizeof out);memcpy(expected,out,sizeof out);memcpy(expected+8+skew,data+n+8,24);
        uint64_t status=native_linux_int_log_v1(in+8+skew,8,out+8+skew,24);
        mismatch+=(status!=0)||(memcmp(in,before,sizeof in)!=0)||(memcmp(out,expected,sizeof out)!=0);
        uint64_t v,l2,l10;
        memcpy(&v,data+n,8);memcpy(&l2,data+n+8,8);memcpy(&l10,data+n+16,8);
        mismatch+=(native_linux_intlog2_scalar_v1((uint32_t)v)!=l2)+(native_linux_intlog10_scalar_v1((uint32_t)v)!=l10);
        calls+=3;
    }
    for(unsigned k=0;k<8;k++)for(unsigned l=0;l<8;l++){
        const size_t il[8]={0,1,4,7,8,9,16,24},ol[8]={0,1,8,16,23,24,25,32};
        if(il[k]==8&&ol[l]==24)continue;
        unsigned char in[48]={0},out[48],expected[48];memset(out,0x63,sizeof out);memcpy(expected,out,sizeof out);
        mismatch+=(native_linux_int_log_v1(in,il[k],out,ol[l])!=(uint64_t)-22)||(memcmp(out,expected,sizeof out)!=0);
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
    int fd=open(argv[1],O_RDONLY);assert(fd>=0);struct stat st;assert(!fstat(fd,&st)&&st.st_size>0&&st.st_size%32==0);
    length=(size_t)st.st_size;data=mmap(NULL,length,PROT_READ,MAP_PRIVATE,fd,0);assert(data!=MAP_FAILED&&!close(fd));
    long page=sysconf(_SC_PAGESIZE);assert(page==4096);
    unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);
    stack_base=mapping+page;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE));fault(mapping);fault(mapping+page+STACK);
    pthread_attr_t a;pthread_t t;assert(!pthread_attr_init(&a)&&!pthread_attr_setguardsize(&a,0)&&!pthread_attr_setstack(&a,stack_base,STACK)&&!pthread_create(&t,&a,worker,NULL)&&!pthread_join(t,NULL)&&!pthread_attr_destroy(&a));
    printf("{\"calls\":%" PRIu64 ",\"mismatches\":%" PRIu64 ",\"stack_bytes\":%u,\"caller_reserve_verified\":%u,\"guard_faults\":2,\"read_only_corpus\":true}\n",calls,mismatch,STACK,RESERVE);
    assert(!munmap(mapping,STACK+2*page)&&!munmap((void *)data,length));return mismatch?1:0;
}

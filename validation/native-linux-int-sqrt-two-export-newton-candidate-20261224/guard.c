/* Exact 16KiB ordinary caller stack, separate guard pages and 4KiB reserve. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <pthread.h>
#include <unistd.h>
#include <stdlib.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <string.h>
extern uint64_t native_linux_int_sqrt64_v1(uint64_t);
extern uint64_t native_linux_int_sqrt32_v1(uint64_t);
extern uint32_t native_linux_int_sqrt64_typed_v1(uint64_t);
extern uint32_t native_linux_int_sqrt_u32_typed_v1(uint32_t);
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
    for(size_t n=0;n<length;n+=24){
        uint64_t mode,v,w;
        memcpy(&mode,data+n,8);memcpy(&v,data+n+8,8);memcpy(&w,data+n+16,8);
        if(mode==0){mismatch+=(native_linux_int_sqrt32_v1(v)!=w)+(native_linux_int_sqrt_u32_typed_v1((uint32_t)v)!=w);}
        else{assert(mode==1);mismatch+=(native_linux_int_sqrt64_v1(v)!=w)+(native_linux_int_sqrt64_typed_v1(v)!=w);}
        calls+=2;
    }
    for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(unsigned char)(i*7+11));
    return NULL;
}
static void fault(const volatile unsigned char *p){
    pid_t child=fork();assert(child>=0);if(!child){volatile unsigned char a=*p;(void)a;_exit(1);}
    int status;assert(waitpid(child,&status,0)==child&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGSEGV);
}
int main(int argc,char **argv){
    assert(argc==2);struct rlimit no_core={0,0};assert(!setrlimit(RLIMIT_CORE,&no_core));
    int fd=open(argv[1],O_RDONLY);assert(fd>=0);struct stat st;assert(!fstat(fd,&st)&&st.st_size>0&&st.st_size%24==0);
    length=(size_t)st.st_size;data=mmap(NULL,length,PROT_READ,MAP_PRIVATE,fd,0);assert(data!=MAP_FAILED&&!close(fd));
    long page=sysconf(_SC_PAGESIZE);assert(page==4096);
    unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);
    stack_base=mapping+page;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE));fault(mapping);fault(mapping+page+STACK);
    pthread_attr_t a;pthread_t t;assert(!pthread_attr_init(&a)&&!pthread_attr_setguardsize(&a,0)&&!pthread_attr_setstack(&a,stack_base,STACK)&&!pthread_create(&t,&a,worker,NULL)&&!pthread_join(t,NULL)&&!pthread_attr_destroy(&a));
    printf("{\"calls\":%" PRIu64 ",\"mismatches\":%" PRIu64 ",\"stack_bytes\":%u,\"caller_reserve_verified\":%u,\"guard_faults\":2,\"read_only_corpus\":true}\n",calls,mismatch,STACK,RESERVE);
    assert(!munmap(mapping,STACK+2*page)&&!munmap((void *)data,length));return mismatch?1:0;
}

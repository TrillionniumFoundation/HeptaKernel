/* Ordinary caller-owned numeric packet fixture; never a kernel buffer. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <pthread.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <string.h>
extern uint64_t native_linux_rational_best_approximation_v1(const uint8_t*,size_t,uint8_t*,size_t);
#define STACK 16384
#define RESERVE 4096
static const uint8_t *data;
static size_t length;
static void *stack_base;
static uint64_t calls,mismatches,refusals;
static uint64_t word(const uint8_t *p){uint64_t x;memcpy(&x,p,8);return x;}
static void *worker(void *unused){
    (void)unused;
    pthread_attr_t a;void *base;size_t stack_bytes;
    assert(!pthread_getattr_np(pthread_self(),&a)&&!pthread_attr_getstack(&a,&base,&stack_bytes));
    assert(base==stack_base&&stack_bytes==STACK&&!pthread_attr_destroy(&a));
    volatile uint8_t reserve[RESERVE];for(unsigned i=0;i<RESERVE;i++)reserve[i]=(uint8_t)(i*7+11);
    for(size_t n=0;n<length;n+=72){
        uint8_t in[80],input_copy[80],out[64],expected[64];
        size_t skew=(n/72)%8,off=8+skew;
        memset(in,0x81,sizeof(in));memcpy(in+16,data+n,32);memcpy(input_copy,in,sizeof(in));
        memset(out,0xbd,sizeof(out));memcpy(expected,out,sizeof(out));
        uint64_t il=word(data+n+32),ol=word(data+n+40),status=word(data+n+48);
        assert(il<=64&&ol<=32);
        if(status==0){memcpy(expected+off,data+n+56,16);}else refusals++;
        uint64_t observed=native_linux_rational_best_approximation_v1(in+16,(size_t)il,out+off,(size_t)ol);
        mismatches+=(observed!=status||memcmp(in,input_copy,sizeof(in))||memcmp(out,expected,sizeof(out)));
        calls++;
    }
    for(unsigned i=0;i<RESERVE;i++)assert(reserve[i]==(uint8_t)(i*7+11));
    return NULL;
}
static void fault(const volatile uint8_t *p){
    pid_t child=fork();assert(child>=0);if(!child){volatile uint8_t a=*p;(void)a;_exit(1);}
    int status;assert(waitpid(child,&status,0)==child&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGSEGV);
}
int main(int argc,char **argv){
    assert(argc==2);struct rlimit no_core={0,0};assert(!setrlimit(RLIMIT_CORE,&no_core));
    int fd=open(argv[1],O_RDONLY);assert(fd>=0);struct stat st;assert(!fstat(fd,&st)&&st.st_size>0&&st.st_size%72==0);
    length=(size_t)st.st_size;data=mmap(NULL,length,PROT_READ,MAP_PRIVATE,fd,0);assert(data!=MAP_FAILED&&!close(fd));
    long page=sysconf(_SC_PAGESIZE);assert(page==4096);
    uint8_t *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);
    stack_base=mapping+page;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE));fault(mapping);fault(mapping+page+STACK);
    pthread_attr_t a;pthread_t t;assert(!pthread_attr_init(&a)&&!pthread_attr_setguardsize(&a,0)&&!pthread_attr_setstack(&a,stack_base,STACK)&&!pthread_create(&t,&a,worker,NULL)&&!pthread_join(t,NULL)&&!pthread_attr_destroy(&a));
    printf("{\"calls\":%" PRIu64 ",\"mismatches\":%" PRIu64 ",\"no_write_refusals\":%" PRIu64 ",\"stack_bytes\":%u,\"caller_reserve_verified\":%u,\"guard_faults\":2}\n",calls,mismatches,refusals,STACK,RESERVE);
    assert(!munmap(mapping,STACK+2*page)&&!munmap((void *)data,length));return mismatches?1:0;
}

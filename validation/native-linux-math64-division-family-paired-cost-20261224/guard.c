/* Existing ordinary arithmetic ABI, copied values only. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <inttypes.h>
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
extern uint64_t native_linux_div64_u64_scalar_v1(uint64_t,uint64_t);
extern uint64_t native_linux_div64_u64_remainder_scalar_v1(uint64_t,uint64_t);
extern int64_t native_linux_div_s64_scalar_v1(int64_t,int32_t);
extern int32_t native_linux_div_s64_remainder_scalar_v1(int64_t,int32_t);
extern int64_t native_linux_div64_s64_scalar_v1(int64_t,int64_t);
extern int64_t native_linux_div64_s64_remainder_scalar_v1(int64_t,int64_t);
#define STACK 16384
#define RESERVE 4096
static const unsigned char *data;static size_t length;static void *stack_base;static uint64_t calls,mismatch;
static void *worker(void *unused){
 (void)unused;pthread_attr_t a;void *base;size_t bytes;
 assert(!pthread_getattr_np(pthread_self(),&a)&&!pthread_attr_getstack(&a,&base,&bytes));assert(base==stack_base&&bytes==STACK&&!pthread_attr_destroy(&a));
 volatile unsigned char reserve[RESERVE];for(unsigned j=0;j<RESERVE;j++)reserve[j]=(unsigned char)(j*7+11);
 for(size_t off=0;off<length;off+=40){
  uint64_t row[5];memcpy(row,data+off,40);uint64_t q,r;
  if(row[0]==0){assert(row[2]);q=native_linux_div64_u64_scalar_v1(row[1],row[2]);r=native_linux_div64_u64_remainder_scalar_v1(row[1],row[2]);}
  else{int64_t n,d;memcpy(&n,&row[1],8);memcpy(&d,&row[2],8);assert(d && !(n==INT64_MIN&&d==-1));
   if(row[0]==1){assert(d>=INT32_MIN&&d<=INT32_MAX);q=(uint64_t)native_linux_div_s64_scalar_v1(n,(int32_t)d);r=(uint64_t)(int64_t)native_linux_div_s64_remainder_scalar_v1(n,(int32_t)d);}
   else{assert(row[0]==2);q=(uint64_t)native_linux_div64_s64_scalar_v1(n,d);r=(uint64_t)native_linux_div64_s64_remainder_scalar_v1(n,d);}
  }
  mismatch+=(q!=row[3])+(r!=row[4]);calls+=2;
 }
 for(unsigned j=0;j<RESERVE;j++)assert(reserve[j]==(unsigned char)(j*7+11));return NULL;
}
static void fault(const volatile unsigned char *p){pid_t child=fork();assert(child>=0);if(!child){volatile unsigned char x=*p;(void)x;_exit(1);}int s;assert(waitpid(child,&s,0)==child&&WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV);}
int main(int argc,char **argv){
 assert(argc==2);struct rlimit no_core={0,0};assert(!setrlimit(RLIMIT_CORE,&no_core));
 int fd=open(argv[1],O_RDONLY);assert(fd>=0);struct stat st;assert(!fstat(fd,&st)&&st.st_size>0&&st.st_size%40==0);
 length=(size_t)st.st_size;data=mmap(NULL,length,PROT_READ,MAP_PRIVATE,fd,0);assert(data!=MAP_FAILED&&!close(fd));
 long page=sysconf(_SC_PAGESIZE);assert(page==4096);
 unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);
 stack_base=mapping+page;assert(!mprotect(stack_base,STACK,PROT_READ|PROT_WRITE));fault(mapping);fault(mapping+page+STACK);
 pthread_attr_t a;pthread_t t;assert(!pthread_attr_init(&a)&&!pthread_attr_setguardsize(&a,0)&&!pthread_attr_setstack(&a,stack_base,STACK)&&!pthread_create(&t,&a,worker,NULL)&&!pthread_join(t,NULL)&&!pthread_attr_destroy(&a));
 printf("{\"calls\":%"PRIu64",\"mismatches\":%"PRIu64",\"stack_bytes\":%u,\"caller_reserve_verified\":%u,\"guard_faults\":2,\"read_only_corpus\":true}\n",calls,mismatch,STACK,RESERVE);
 assert(!munmap(mapping,STACK+2*page)&&!munmap((void*)data,length));return mismatch?1:0;
}

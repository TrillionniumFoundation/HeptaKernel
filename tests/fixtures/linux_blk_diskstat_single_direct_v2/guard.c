#define _GNU_SOURCE
#include <pthread.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
#include <signal.h>
typedef uint32_t (*one_t)(uint64_t);
typedef uint32_t (*total_t)(uint64_t,uint64_t,uint64_t,uint64_t);
static one_t one;static total_t total;static unsigned calls;static unsigned char *base;
static void *work(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)reserve<(uintptr_t)base||(uintptr_t)(reserve+4096)>(uintptr_t)(base+16384))return(void*)1;
 const uint64_t v[]={0,1,999999,1000000,1000001,UINT64_C(4294967296)*1000000-1,UINT64_C(4294967296)*1000000,UINT64_C(4294967296)*1000000+1,UINT64_MAX-1,UINT64_MAX};
 for(unsigned i=0;i<10;i++){uint64_t a=v[i],b=v[(i+3)%10],c=v[(i+5)%10],d=v[(i+7)%10];if(one(a)!=(uint32_t)(a/1000000)||total(a,b,c,d)!=(uint32_t)((a+b+c+d)/1000000))return(void*)2;calls+=2;}
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)3;return 0;
}
static int fault(unsigned char*p){pid_t c=fork();if(c<0)return 0;if(!c){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return 0;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(int argc,char**argv){
 if(argc!=2)return 1;struct rlimit r={0,0};if(setrlimit(RLIMIT_CORE,&r)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 void *l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!l)return 3;*(void**)(&one)=dlsym(l,"native_linux_blk_diskstat_single_ms_value_v1");*(void**)(&total)=dlsym(l,"native_linux_blk_diskstat_total_ms_value_v1");if(!one||!total)return 4;
 unsigned char*area=mmap(0,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(area==MAP_FAILED)return 5;base=area+4096;if(mprotect(base,16384,PROT_READ|PROT_WRITE))return 6;
 pthread_attr_t attr;pthread_t t;void *ret=0,*addr=0;size_t sz=0;
 if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,base,16384)||pthread_attr_getstack(&attr,&addr,&sz)||addr!=base||sz!=16384||pthread_create(&t,&attr,work,0)||pthread_join(t,&ret)||ret||calls!=20)return 7;
 if(!fault(area)||!fault(base+16384))return 8;
 puts("{\"status\":\"PASS\",\"calls\":20,\"actual_guard_faults\":2,\"stack_bytes\":16384,\"reserve_bytes\":4096}");return 0;
}

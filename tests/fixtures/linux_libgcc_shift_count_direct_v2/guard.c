#define _GNU_SOURCE
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
#include <signal.h>
typedef uint64_t (*cmp_t)(int64_t,int64_t);
typedef uint64_t (*ush_t)(uint64_t,uint64_t);
typedef int64_t (*ssh_t)(int64_t,int64_t);
typedef bool (*valid_t)(int64_t);
static cmp_t cmp;static ush_t shl,shr;static ssh_t sar;static valid_t valid;
static unsigned calls;static unsigned char *base;
static void *work(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)reserve<(uintptr_t)base||(uintptr_t)(reserve+4096)>(uintptr_t)(base+16384))return(void*)1;
 for(unsigned n=0;n<64;n++){uint64_t x=UINT64_MAX-UINT64_C(0x1000100010001)*n;int64_t a=(int64_t)x,b=(int64_t)(x^UINT64_C(0x8000000000000000));uint64_t w=a<b?0:(a>b?2:1);
  if(cmp(a,b)!=w||shl(x,n)!=(x<<n)||shr(x,n)!=(x>>n)||sar(a,n)!=(a>>n)||!valid(n))return(void*)2;calls+=5;}
 const int64_t invalid[]={INT64_MIN,-128,-1,64,65,128,INT64_MAX};for(unsigned i=0;i<7;i++){if(valid(invalid[i]))return(void*)3;calls++;}
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)4;return 0;
}
static int fault(unsigned char*p){pid_t c=fork();if(c<0)return 0;if(!c){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return 0;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(int argc,char**argv){
 if(argc!=2)return 1;struct rlimit r={0,0};if(setrlimit(RLIMIT_CORE,&r)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!l)return 3;
 *(void**)(&cmp)=dlsym(l,"native_linux_libgcc_cmpdi2_v1");*(void**)(&shl)=dlsym(l,"native_linux_libgcc_ashldi3_v1");*(void**)(&sar)=dlsym(l,"native_linux_libgcc_ashrdi3_v1");*(void**)(&shr)=dlsym(l,"native_linux_libgcc_lshrdi3_v1");*(void**)(&valid)=dlsym(l,"native_linux_libgcc_shift_count_valid_v1");if(!cmp||!shl||!sar||!shr||!valid)return 4;
 unsigned char*area=mmap(0,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(area==MAP_FAILED)return 5;base=area+4096;if(mprotect(base,16384,PROT_READ|PROT_WRITE))return 6;
 pthread_attr_t attr;pthread_t t;void *ret=0,*addr=0;size_t sz=0;
 if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,base,16384)||pthread_attr_getstack(&attr,&addr,&sz)||addr!=base||sz!=16384||pthread_create(&t,&attr,work,0)||pthread_join(t,&ret)||ret||calls!=327)return 7;
 if(!fault(area)||!fault(base+16384))return 8;puts("{\"status\":\"PASS\",\"calls\":327,\"actual_guard_faults\":2,\"stack_bytes\":16384,\"reserve_bytes\":4096}");return 0;
}

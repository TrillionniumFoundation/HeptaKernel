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

typedef uint64_t (*one_t)(uint64_t);
typedef uint64_t (*u32q)(uint64_t,uint32_t);typedef uint32_t (*u32r)(uint64_t,uint32_t);
typedef uint64_t (*u64q)(uint64_t,uint64_t);typedef uint64_t (*u64r)(uint64_t,uint64_t);
typedef int64_t (*s32q)(int64_t,int32_t);typedef int32_t (*s32r)(int64_t,int32_t);
typedef int64_t (*s64q)(int64_t,int64_t);typedef int64_t (*s64r)(int64_t,int64_t);
static one_t min,avg,win;static u32q q32;static u32r r32;static u64q q64;static u64r r64;static s32q sq32;static s32r sr32;static s64q sq64;static s64r sr64;
static unsigned calls;static unsigned char *base;
static int resolve(void*l){
#define D(v,s) *(void**)(&v)=dlsym(l,s);if(!v)return 0;
 D(min,"native_linux_blk_latency_min_us_value_v1");D(avg,"native_linux_blk_latency_avg_us_value_v1");D(win,"native_linux_blk_latency_win_ms_value_v1");
 D(q32,"native_linux_div_u64_scalar_v1");D(r32,"native_linux_div_u64_remainder_scalar_v1");D(q64,"native_linux_div64_u64_scalar_v1");D(r64,"native_linux_div64_u64_remainder_scalar_v1");D(sq32,"native_linux_div_s64_scalar_v1");D(sr32,"native_linux_div_s64_remainder_scalar_v1");D(sq64,"native_linux_div64_s64_scalar_v1");D(sr64,"native_linux_div64_s64_remainder_scalar_v1");
#undef D
 return 1;
}
static void *work(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)reserve<(uintptr_t)base||(uintptr_t)(reserve+4096)>(uintptr_t)(base+16384))return(void*)1;
 const uint64_t v[]={0,1,999,1000,1001,999999,1000000,1000001,UINT64_MAX-1,UINT64_MAX};
 for(unsigned i=0;i<10;i++){uint64_t a=v[i],b=v[(i+3)%10]|1;uint32_t d=(uint32_t)b|1;int64_t n=(int64_t)(a>>1);if(i&1)n=-n;int32_t sd=i&1?-37:37;int64_t ld=i&1?-1000003:1000003;
 if(min(a)!=a/1000||avg(a)!=a/1000||win(a)!=a/1000000||q32(a,d)!=a/d||r32(a,d)!=a%d||q64(a,b)!=a/b||r64(a,b)!=a%b||sq32(n,sd)!=n/sd||sr32(n,sd)!=n%sd||sq64(n,ld)!=n/ld||sr64(n,ld)!=n%ld)return(void*)2;calls+=11;}
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)3;return 0;
}
static int fault(unsigned char*p){pid_t c=fork();if(c<0)return 0;if(!c){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return 0;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(int argc,char**argv){
 if(argc!=2)return 1;struct rlimit r={0,0};if(setrlimit(RLIMIT_CORE,&r)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 void *l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!l)return 3;if(!resolve(l))return 4;
 unsigned char*area=mmap(0,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(area==MAP_FAILED)return 5;base=area+4096;if(mprotect(base,16384,PROT_READ|PROT_WRITE))return 6;
 pthread_attr_t attr;pthread_t t;void *ret=0,*addr=0;size_t sz=0;
 if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,base,16384)||pthread_attr_getstack(&attr,&addr,&sz)||addr!=base||sz!=16384||pthread_create(&t,&attr,work,0)||pthread_join(t,&ret)||ret||calls!=110)return 7;
 if(!fault(area)||!fault(base+16384))return 8;
 puts("{\"status\":\"PASS\",\"calls\":110,\"actual_guard_faults\":2,\"stack_bytes\":16384,\"reserve_bytes\":4096}");return 0;
}

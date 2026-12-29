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
typedef uint64_t (*fn_t)(uint8_t,uint64_t,int32_t);
static fn_t fn;static unsigned calls;static unsigned char *base;
static uint64_t model(uint8_t s,uint64_t x,int32_t n){
 if(n<0||n>63)return 256;if(!n)return s;if(s>15)return 256;
 x&=(UINT64_C(1)<<n)-1;unsigned k=((unsigned)n+3)&~3U;unsigned v=s;
 while(k){unsigned b=(unsigned)((x>>(--k))&1);unsigned high=v>>3;v=((v<<1)&15)^((high^b)?7:0);}return v;
}
static void *work(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)reserve<(uintptr_t)base||(uintptr_t)(reserve+4096)>(uintptr_t)(base+16384))return(void*)1;
 for(int n=0;n<64;n++){uint64_t x=UINT64_MAX-UINT64_C(0x100000000000001)*n;if(fn((uint8_t)(n&15),x,n)!=model((uint8_t)(n&15),x,n))return(void*)2;calls++;}
 if(fn(255,UINT64_MAX,0)!=255||fn(16,1,1)!=256||fn(0,UINT64_MAX,64)!=256||fn(0,0,-1)!=256)return(void*)3;calls+=4;
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)4;return 0;
}
static int fault(unsigned char*p){pid_t c=fork();if(c<0)return 0;if(!c){*(volatile unsigned char*)p=1;_exit(0);}int st;if(waitpid(c,&st,0)!=c)return 0;return WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV;}
int main(int argc,char**argv){
 if(argc!=2)return 1;struct rlimit r={0,0};if(setrlimit(RLIMIT_CORE,&r)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!l)return 3;*(void**)(&fn)=dlsym(l,"native_linux_crc4_checked_value_v1");if(!fn)return 4;
 unsigned char*area=mmap(0,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(area==MAP_FAILED)return 5;base=area+4096;if(mprotect(base,16384,PROT_READ|PROT_WRITE))return 6;
 pthread_attr_t attr;pthread_t t;void *ret=0,*addr=0;size_t sz=0;
 if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,base,16384)||pthread_attr_getstack(&attr,&addr,&sz)||addr!=base||sz!=16384||pthread_create(&t,&attr,work,0)||pthread_join(t,&ret)||ret||calls!=68)return 7;
 if(!fault(area)||!fault(base+16384))return 8;puts("{\"status\":\"PASS\",\"calls\":68,\"actual_guard_faults\":2,\"stack_bytes\":16384,\"reserve_bytes\":4096}");return 0;
}

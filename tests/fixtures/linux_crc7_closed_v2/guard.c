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
typedef uint8_t (*fn_t)(uint8_t,uint8_t);
typedef uint8_t (*fn8_t)(uint8_t,uint8_t,uint8_t); static fn8_t ms,ls; static fn_t fn;static unsigned calls;static unsigned char*base;
static uint8_t model(uint8_t s,uint8_t b){uint32_t v=s^b;for(unsigned i=0;i<8;i++)v=((v<<1)&255)^((v&128)?18:0);return(uint8_t)v;}
static uint8_t model8(uint8_t s,uint8_t b,uint8_t p,int reflected){uint32_t v=s^b;for(unsigned i=0;i<8;i++)v=reflected?((v>>1)^((v&1)?p:0)):(((v<<1)&255)^((v&128)?p:0));return(uint8_t)v;}
static void *work(void*unused){
 (void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)reserve<(uintptr_t)base||(uintptr_t)(reserve+4096)>(uintptr_t)(base+16384))return(void*)1;
 for(unsigned b=0;b<256;b++){uint8_t s=(uint8_t)((b*17+31)&255);if(fn(s,(uint8_t)b)!=model(s,(uint8_t)b))return(void*)2;if(ms(s,b,b)!=model8(s,b,b,0)||ls(s,b,b)!=model8(s,b,b,1))return(void*)4;calls+=3;}
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)3;return 0;
}
static int fault(unsigned char*p){pid_t c=fork();if(c<0)return 0;if(!c){*(volatile unsigned char*)p=1;_exit(0);}int st;if(waitpid(c,&st,0)!=c)return 0;return WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV;}
int main(int argc,char**argv){
 if(argc!=2)return 1;struct rlimit r={0,0};if(setrlimit(RLIMIT_CORE,&r)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!l)return 3;*(void**)(&fn)=dlsym(l,"native_linux_crc7_be_byte_value_v1");*(void**)(&ms)=dlsym(l,"native_linux_crc8_msb_byte_value_v1");*(void**)(&ls)=dlsym(l,"native_linux_crc8_lsb_byte_value_v1");if(!fn||!ms||!ls)return 4;
 unsigned char*area=mmap(0,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(area==MAP_FAILED)return 5;base=area+4096;if(mprotect(base,16384,PROT_READ|PROT_WRITE))return 6;
 pthread_attr_t attr;pthread_t t;void *ret=0,*addr=0;size_t sz=0;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,base,16384)||pthread_attr_getstack(&attr,&addr,&sz)||addr!=base||sz!=16384||pthread_create(&t,&attr,work,0)||pthread_join(t,&ret)||ret||calls!=768)return 7;
 if(!fault(area)||!fault(base+16384))return 8;puts("{\"status\":\"PASS\",\"calls\":768,\"actual_guard_faults\":2,\"stack_bytes\":16384,\"reserve_bytes\":4096}");return 0;
}

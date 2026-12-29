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
typedef uint32_t (*scalar)(uint32_t,uint8_t);
static scalar fn;
static unsigned calls;
static unsigned char *base;
static uint32_t model(uint32_t v,uint8_t b){v^=b;for(unsigned i=0;i<8;i++)v=(v>>1)^((v&1)?UINT32_C(0xedb88320):0);return v;}
static void *work(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)reserve<(uintptr_t)base||(uintptr_t)(reserve+4096)>(uintptr_t)(base+16384))return (void*)1;
 for(unsigned i=0;i<256;i++){uint32_t seed=UINT32_C(0xffffffff)-UINT32_C(65537)*i;if(fn(seed,(uint8_t)i)!=model(seed,(uint8_t)i))return(void*)2;calls++;}
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)3;
 return 0;
}
static int fault(unsigned char *p){pid_t c=fork();if(c<0)return 0;if(!c){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return 0;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(int argc,char **argv){
 if(argc!=2)return 1;
 struct rlimit r={0,0};if(setrlimit(RLIMIT_CORE,&r)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!lib)return 3;*(void **)(&fn)=dlsym(lib,"native_linux_blk_crc32_le_byte_scalar_v1");if(!fn)return 4;
 unsigned char *area=mmap(0,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(area==MAP_FAILED)return 5;base=area+4096;if(mprotect(base,16384,PROT_READ|PROT_WRITE))return 6;
 pthread_attr_t attr;pthread_t t;void *ret=0,*addr=0;size_t sz=0;
 if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,base,16384)||pthread_attr_getstack(&attr,&addr,&sz)||addr!=base||sz!=16384||pthread_create(&t,&attr,work,0)||pthread_join(t,&ret)||ret||calls!=256)return 7;
 if(!fault(area)||!fault(base+16384))return 8;
 puts("{\"status\":\"PASS\",\"calls\":256,\"actual_guard_faults\":2,\"stack_bytes\":16384,\"reserve_bytes\":4096}");return 0;
}

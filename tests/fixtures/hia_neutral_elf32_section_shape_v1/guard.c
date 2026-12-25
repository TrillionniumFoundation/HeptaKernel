#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
extern uint64_t native_hia_neutral_elf32_section_shape_v1(const unsigned char*,uint64_t);
static unsigned char *stack_base,*input;
static unsigned calls;
static const unsigned char sample[2048]={
#include "sample.inc"
};
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
 // At both physical ends, valid anonymous metadata only; never map executable.
 if(native_hia_neutral_elf32_section_shape_v1(input,2048)!=1)return(void*)2;calls++;
 if(native_hia_neutral_elf32_section_shape_v1(input+2048,2048)!=1)return(void*)3;calls++;
 if(native_hia_neutral_elf32_section_shape_v1(input,51)!=0)return(void*)4;calls++;
 if(native_hia_neutral_elf32_section_shape_v1(input+4095,1)!=0)return(void*)5;calls++;
 if(native_hia_neutral_elf32_section_shape_v1(input+4096,0)!=0)return(void*)6;calls++;
 if(native_hia_neutral_elf32_section_shape_v1(input,2049)!=0)return(void*)7;calls++;
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)8;
 return NULL;
}
static int fault(unsigned char*p){pid_t c=fork();if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;return c>0&&waitpid(c,&s,0)==c&&WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit lim={0,0};if(setrlimit(RLIMIT_CORE,&lim)||sysconf(_SC_PAGESIZE)!=4096)return 1;
 unsigned char *s=mmap(0,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*p=mmap(0,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(s==MAP_FAILED||p==MAP_FAILED)return 2;stack_base=s+4096;input=p+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE))return 3;
 memcpy(input,sample,2048);memcpy(input+2048,sample,2048);if(mprotect(input,4096,PROT_READ))return 4;
 pthread_attr_t a;pthread_t t;void *rc;if(pthread_attr_init(&a)||pthread_attr_setguardsize(&a,0)||pthread_attr_setstack(&a,stack_base,16384)||pthread_create(&t,&a,worker,0)||pthread_join(t,&rc))return 5;
 if(rc||calls!=6||memcmp(input,sample,2048)||memcmp(input+2048,sample,2048))return 6;
 if(!fault(s)||!fault(s+20480)||!fault(p)||!fault(p+8192)||!fault(input))return 7;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":6,\"guard_faults\":5,\"readonly_input_unchanged\":true}");return 0;
}

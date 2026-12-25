#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#define DECL(n) extern uint64_t native_hia_neutral_elf32_info_link_##n##_stage_v1(const unsigned char*,uint64_t)
DECL(geometry);DECL(names);DECL(relations);
typedef uint64_t (*fun)(const unsigned char*,uint64_t);
static fun fs[]={native_hia_neutral_elf32_info_link_geometry_stage_v1,native_hia_neutral_elf32_info_link_names_stage_v1,native_hia_neutral_elf32_info_link_relations_stage_v1};
static unsigned char *stack_base,*input,*bad;static unsigned calls;
static const unsigned char good[2048]={
#include "sample.inc"
};
static const unsigned char malformed[2048]={
#include "bad.inc"
};
static int all(const unsigned char*p,uint64_t n,int rev,unsigned expect){
 // No phase result is passed to another; all independently inspect the same immutable input.
 unsigned mask=0;for(unsigned z=0;z<3;z++){unsigned i=rev?2-z:z;uint64_t v=fs[i](p,n);if(v>1)return 0;mask|=(unsigned)v<<i;calls++;}return mask==expect;
}
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 if(!all(input,2048,0,7)||!all(input+2048,2048,1,7))return(void*)2;
 if(!all(bad+2048,2048,0,4)||!all(bad,2048,1,4))return(void*)3;
 if(!all(input,51,0,0)||!all(input+4095,1,1,0)||!all(input+4096,0,0,0)||!all(input,2049,1,0))return(void*)4;
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)5;return NULL;
}
static int fault(unsigned char*p){pid_t c=fork();if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;return c>0&&waitpid(c,&s,0)==c&&WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit lim={0,0};if(setrlimit(RLIMIT_CORE,&lim)||sysconf(_SC_PAGESIZE)!=4096)return 1;
 unsigned char *s=mmap(0,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*p=mmap(0,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*q=mmap(0,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(s==MAP_FAILED||p==MAP_FAILED||q==MAP_FAILED)return 2;
 stack_base=s+4096;input=p+4096;bad=q+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE)||mprotect(bad,4096,PROT_READ|PROT_WRITE))return 3;
 memcpy(input,good,2048);memcpy(input+2048,good,2048);memcpy(bad,malformed,2048);memcpy(bad+2048,malformed,2048);
 if(mprotect(input,4096,PROT_READ)||mprotect(bad,4096,PROT_READ))return 4;
 pthread_attr_t a;pthread_t t;void*rc;if(pthread_attr_init(&a)||pthread_attr_setguardsize(&a,0)||pthread_attr_setstack(&a,stack_base,16384)||pthread_create(&t,&a,worker,0)||pthread_join(t,&rc))return 5;
 if(rc||calls!=24||memcmp(input,good,2048)||memcmp(input+2048,good,2048)||memcmp(bad,malformed,2048)||memcmp(bad+2048,malformed,2048))return 6;
 if(!fault(s)||!fault(s+20480)||!fault(p)||!fault(p+8192)||!fault(input)||!fault(q)||!fault(q+8192)||!fault(bad))return 7;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":24,\"complete_three_phase_sequences\":8,\"guard_faults\":8,\"readonly_input_unchanged\":true}");return 0;
}

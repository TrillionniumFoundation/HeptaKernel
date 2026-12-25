// SPDX-License-Identifier: GPL-2.0-only
/* Anonymous literal text values only; no actual path or system input. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
extern uint64_t native_linux_glob_match_v1(const void*,uint64_t,const void*,uint64_t);
extern uint64_t native_linux_glob_match_len_v1(const void*,uint64_t,const void*,uint64_t);
#define MATCH native_linux_glob_match_v1
#define LEN native_linux_glob_match_len_v1
#define BAD (UINT64_C(1)<<63)
static unsigned char *stack_base,*pattern,*text;static unsigned calls;
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 if(MATCH(pattern,4096,text,4096)!=1||LEN(pattern,4096,text,4095)!=1)return(void*)2;calls+=2;
 if(MATCH("[a-z]*[!q]",sizeof("[a-z]*[!q]"),"abc",4)!=1||LEN("[a-z]*[!q]",sizeof("[a-z]*[!q]"),"abc",3)!=1||MATCH("[!a]",5,"b",2)!=1||LEN("[!a]",5,"a",1)!=0)return(void*)3;calls+=4;
 if(MATCH("*a",3,"bbba",5)!=1||LEN("*a",3,"bbb",3)!=0||LEN("*",2,NULL,0)!=1)return(void*)4;calls+=3;
 if(MATCH("a",2,"a",1)!=BAD||MATCH("*",1,"b",2)!=BAD||LEN("[a",2,"a",1)!=BAD||LEN("\\",1,"a",1)!=BAD||LEN(NULL,4097,NULL,0)!=BAD)return(void*)5;calls+=5;
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)6;
 return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED||b==MAP_FAILED)return 3;stack_base=st+4096;pattern=a+4096;text=b+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(pattern,4096,PROT_READ|PROT_WRITE)||mprotect(text,4096,PROT_READ|PROT_WRITE))return 4;
 memset(pattern,'?',4095);pattern[4095]=0;memset(text,'a',4095);text[4095]=0;
 if(mprotect(pattern,4096,PROT_READ)||mprotect(text,4096,PROT_READ))return 4;
 pthread_attr_t attr;pthread_t t;void*rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=14||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+8192)||!fault(b)||!fault(b+8192)||!fault(pattern)||!fault(text))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":14,\"guard_faults\":8}");return 0;
}

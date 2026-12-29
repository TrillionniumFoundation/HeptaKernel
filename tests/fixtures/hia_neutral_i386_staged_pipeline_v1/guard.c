// SPDX-License-Identifier: GPL-2.0-only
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
#include "cases.h"
extern uint64_t native_hia_neutral_i386_codegen_dispatch_v1(uint64_t,const void*,uint64_t,void*,uint64_t);
extern uint64_t native_hia_neutral_i386_joint_check_fixed_v1(const void*,uint64_t,const void*,uint64_t);
extern uint64_t native_hia_neutral_i386_joint_check_ops_v1(const void*,uint64_t);
extern uint64_t native_hia_neutral_i386_joint_copy_slices_v1(const void*,uint64_t,void*,uint64_t);
extern uint64_t native_hia_neutral_i386_joint_image_v1(uint64_t,const void*,uint64_t,void*,uint64_t);
extern const unsigned char ref_start[],ref_end[],bundle_start[],bundle_end[],packed_start[],packed_end[],image_start[],image_end[];
__asm__(".section .rodata\n.global ref_start\n.global ref_end\nref_start:\n.incbin \"reference.bin\"\nref_end:\n.global bundle_start\n.global bundle_end\nbundle_start:\n.incbin \"bundle.bin\"\nbundle_end:\n.global packed_start\n.global packed_end\npacked_start:\n.incbin \"packed.bin\"\npacked_end:\n.global image_start\n.global image_end\nimage_start:\n.incbin \"image.bin\"\nimage_end:\n.previous\n");
static unsigned char *stack_base,*bundle_buf,*pack_buf,*image_buf;static unsigned calls,neg;
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *bundle=bundle_buf+(side?8192-4180:0),*packed=pack_buf+(side?4096-614:0),*image=image_buf+(side?8192-4352:0);
  if(mprotect(bundle_buf,8192,PROT_READ|PROT_WRITE)||mprotect(pack_buf,4096,PROT_READ|PROT_WRITE)||mprotect(image_buf,8192,PROT_READ|PROT_WRITE))return(void*)2;
  memset(bundle,0xa5,4180);memcpy(bundle,bundle_start,28);
  for(unsigned i=0;i<8;i++){
   const struct test_case *c=&cases[i];if(native_hia_neutral_i386_codegen_dispatch_v1(c->kind,c->input,c->len,bundle+c->offset,c->size)!=c->size)return(void*)3;calls++;
  }
  if(memcmp(bundle,bundle_start,4180)||mprotect(bundle_buf,8192,PROT_READ))return(void*)4;
  if(native_hia_neutral_i386_joint_check_fixed_v1(bundle,4180,ref_start,4180)!=0)return(void*)5;calls++;
  if(native_hia_neutral_i386_joint_check_ops_v1(bundle,4180)!=0)return(void*)5;calls++;
  if(native_hia_neutral_i386_joint_copy_slices_v1(bundle,4180,packed,614)!=614||memcmp(packed,packed_start,614))return(void*)6;calls++;
  if(mprotect(pack_buf,4096,PROT_READ))return(void*)7;
  if(native_hia_neutral_i386_joint_image_v1(0x08048000,packed,614,image,4352)!=4352||memcmp(image,image_start,4352))return(void*)8;calls++;
  if(mprotect(bundle_buf,8192,PROT_READ|PROT_WRITE))return(void*)9;bundle[4179]^=1;if(mprotect(bundle_buf,8192,PROT_READ))return(void*)9;
  if(native_hia_neutral_i386_joint_check_fixed_v1(bundle,4180,ref_start,4180)==0)return(void*)10;neg++;
  if(memcmp(packed,packed_start,614)||memcmp(image,image_start,4352))return(void*)11;
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)12;return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096||ref_end-ref_start!=4180||bundle_end-bundle_start!=4180||packed_end-packed_start!=614||image_end-image_start!=4352)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,16384,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*c=mmap(NULL,16384,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED||b==MAP_FAILED||c==MAP_FAILED)return 3;stack_base=st+4096;bundle_buf=a+4096;pack_buf=b+4096;image_buf=c+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(bundle_buf,8192,PROT_READ|PROT_WRITE)||mprotect(pack_buf,4096,PROT_READ|PROT_WRITE)||mprotect(image_buf,8192,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(mprotect(image_buf,8192,PROT_READ)||calls!=24||neg!=2||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+12288)||!fault(bundle_buf)||!fault(b)||!fault(b+8192)||!fault(pack_buf)||!fault(c)||!fault(c+12288)||!fault(image_buf))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_stage_calls\":24,\"rejected_fixed_mutations\":2,\"guard_faults\":11}");return 0;
}

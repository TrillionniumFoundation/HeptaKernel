// SPDX-License-Identifier: GPL-2.0-only
/* Actual guarded user-space stack probe on copied numeric byte arrays only. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>

extern uint64_t native_linux_pack_u64_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_unpack_u64_values_v1(const void*,uint64_t,void*,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_pack_fields_values_v1(void*,uint64_t,const void*,uint64_t,const void*,uint64_t);
extern uint64_t native_linux_unpack_fields_values_v1(const void*,uint64_t,void*,uint64_t,const void*,uint64_t);
static uint8_t packed[4096],fields_data[64],fields_packed[64],unpacked[64],table[520],expected[64];
static unsigned char *stack_base;static unsigned calls;
static uint8_t rev(uint8_t x){uint8_t y=0;for(unsigned i=0;i<8;i++)y|=((x>>i)&1)<<(7-i);return y;}
static void init_table(void){uint64_t h=64|(UINT64_C(7)<<16);memcpy(table,&h,8);for(unsigned i=0;i<64;i++){uint64_t r=(i*8+7)|((uint64_t)(i*8)<<16)|((uint64_t)i<<32)|(UINT64_C(1)<<48);memcpy(table+8+i*8,&r,8);fields_data[i]=(uint8_t)(i*53+9);expected[i]=rev(fields_data[i]);}}
static void *worker(void *unused)
{
	(void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
	if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
	const uint64_t value=UINT64_C(0xcafe112233449abc),range=(UINT64_C(32767)<<32)|32704;
	if(native_linux_pack_u64_values_v1(packed,4096,value,32767,32704,7))return (void*)2;calls++;
	uint64_t out=0;if(native_linux_unpack_u64_values_v1(packed,4096,&out,8,range,7)||out!=value)return (void*)3;calls++;
	for(unsigned i=0;i<4088;i++)if(packed[i]!=0)return (void*)4;
	if(native_linux_pack_fields_values_v1(fields_packed,64,fields_data,64,table,sizeof(table))||memcmp(fields_packed,expected,64))return (void*)5;calls++;
	if(native_linux_unpack_fields_values_v1(fields_packed,64,unpacked,64,table,sizeof(table))||memcmp(unpacked,fields_data,64))return (void*)6;calls++;
	/* A late overlapping descriptor must reject before touching earlier fields. */
	memcpy(table+8+63*8,table+8,8);
	if(native_linux_pack_fields_values_v1(fields_packed,64,fields_data,64,table,sizeof(table))!=UINT64_C(0x8000000000000000)||memcmp(fields_packed,expected,64))return (void*)7;calls++;
	if(native_linux_unpack_fields_values_v1(fields_packed,64,unpacked,64,table,sizeof(table))!=UINT64_C(0x8000000000000000)||memcmp(unpacked,fields_data,64))return (void*)8;calls++;
	for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return (void*)9;return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void)
{
	struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;init_table();long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
	unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(region==MAP_FAILED)return 4;stack_base=region+page;
	if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE))return 5;
	pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 6;
	void *address;size_t actual;if(pthread_attr_getstack(&attr,&address,&actual)||address!=stack_base||actual!=16384)return 7;
	pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 8;pthread_attr_destroy(&attr);
	if(rc){fprintf(stderr,"ordinary worker check %lu\n",(unsigned long)(uintptr_t)rc);return 9;}
	if(calls!=6||!guard_fault(region)||!guard_fault(region+page+16384))return 10;
	if(munmap(region,16384+2*page))return 11;
	printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":6,\"guard_faults\":2,\"max_byte_view\":4096,\"max_descriptor_count\":64}\n");return 0;
}

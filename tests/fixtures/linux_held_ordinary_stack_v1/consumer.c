/* Ordinary user-owned copied values only; 16KiB stack + guard pages. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#define STACK_BYTES 16384
#define RESERVE 4096
#define NLS_DECL(tag) \
extern uint64_t native_linux_nls_##tag##_uni2char_v1(void*,uint64_t,uint64_t,uint64_t); \
extern uint64_t native_linux_nls_##tag##_char2uni_v1(const void*,uint64_t,void*,uint64_t,uint64_t); \
extern uint64_t native_linux_nls_##tag##_tolower_v1(uint64_t); \
extern uint64_t native_linux_nls_##tag##_toupper_v1(uint64_t); \
extern uint64_t native_linux_nls_##tag##_strnicmp_v1(const void*,uint64_t,const void*,uint64_t,uint64_t); \
extern uint64_t native_linux_nls_##tag##_nullsize_v1(void);
NLS_DECL(cp737) NLS_DECL(cp775) NLS_DECL(cp852) NLS_DECL(cp855)
NLS_DECL(cp857) NLS_DECL(cp860) NLS_DECL(cp874) NLS_DECL(iso8859_6) NLS_DECL(cp1255)
#define U_DECL(o,w) \
extern uint64_t native_linux_get_unaligned_##o##w##_v1(const void*,uint64_t,uint64_t); \
extern uint64_t native_linux_put_unaligned_##o##w##_v1(void*,uint64_t,uint64_t,uint64_t);
U_DECL(le,16) U_DECL(le,24) U_DECL(le,32) U_DECL(le,64)
U_DECL(be,16) U_DECL(be,24) U_DECL(be,32) U_DECL(be,48) U_DECL(be,64)
extern uint64_t native_linux_get_unaligned_le64_checked_v1(const void*,uint64_t,uint64_t,void*,uint64_t);
extern uint64_t native_linux_get_unaligned_be64_checked_v1(const void*,uint64_t,uint64_t,void*,uint64_t);
extern uint64_t native_linux_errname_v1(uint64_t,void*,uint64_t);
static unsigned calls;
static unsigned char *stack_base;
static unsigned char inA[2]={'A',0x61}, inB[2]={'a',0x62};
struct guarded { unsigned char left[8], data[32], right[8]; };
static struct guarded b;
static void init(void){memset(&b,0x91,sizeof(b));}
static bool canary(void){for(unsigned i=0;i<8;i++)if(b.left[i]!=0x91||b.right[i]!=0x91)return false;return true;}
static bool tail(unsigned off){for(unsigned i=off;i<32;i++)if(b.data[i]!=0x91)return false;return true;}
#define CHECK(c) do{if(!(c))return(void*)(uintptr_t)(__LINE__);calls++;}while(0)
#define NLS(tag) do{ \
 init();CHECK(native_linux_nls_##tag##_uni2char_v1(b.data,2,65,1)==1&&b.data[0]=='A'&&tail(1)&&canary()); \
 init();CHECK(native_linux_nls_##tag##_char2uni_v1(inA,1,b.data,4,1)==1&&b.data[0]=='A'&&b.data[1]==0&&tail(2)&&canary()); \
 CHECK(native_linux_nls_##tag##_tolower_v1(65)==97); \
 CHECK(native_linux_nls_##tag##_toupper_v1(97)==65); \
 CHECK(native_linux_nls_##tag##_strnicmp_v1(inA,1,inB,1,1)==0&&inA[0]=='A'&&inB[0]=='a'); \
 CHECK(native_linux_nls_##tag##_nullsize_v1()==1); \
}while(0)
static uint64_t value(unsigned n,bool be){
 uint64_t v=0;for(unsigned i=0;i<n;i++){unsigned off=be?n-1-i:i;v|=(uint64_t)(i+2)<<(8*off);}return v;
}
static unsigned char raw[9]={1,2,3,4,5,6,7,8,9};
static bool stored(unsigned n,bool be,uint64_t v){
 for(unsigned i=0;i<n;i++){unsigned j=be?n-1-i:i;if(b.data[i+1]!=(unsigned char)(v>>(8*j)))return false;}
 return b.data[0]==0x91&&tail(n+1)&&canary();
}
#define U(o,w,be) do{ \
 CHECK(native_linux_get_unaligned_##o##w##_v1(raw,sizeof(raw),1)==value(w/8,be)); \
 init();CHECK(native_linux_put_unaligned_##o##w##_v1(b.data,sizeof(b.data),1,0x0102030405060708ULL)==0&&stored(w/8,be,0x0102030405060708ULL)); \
}while(0)
static void *worker(void *unused)
{
 (void)unused;volatile unsigned char reserve[RESERVE];
 for(size_t i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[RESERVE-1]>=(uintptr_t)stack_base+STACK_BYTES)return(void*)1;
 NLS(cp737);NLS(cp775);NLS(cp852);NLS(cp855);NLS(cp857);NLS(cp860);NLS(cp874);NLS(iso8859_6);NLS(cp1255);
 init();CHECK(native_linux_errname_v1((uint64_t)-5,b.data,sizeof(b.data))==4&&!memcmp(b.data,"-EIO",5)&&tail(5)&&canary());
 U(le,16,false);U(le,24,false);U(le,32,false);U(le,64,false);
 U(be,16,true);U(be,24,true);U(be,32,true);U(be,48,true);U(be,64,true);
 init();uint64_t v=value(8,false);CHECK(native_linux_get_unaligned_le64_checked_v1(raw,sizeof(raw),1,b.data,8)==0&&!memcmp(b.data,&v,8)&&tail(8)&&canary());
 init();v=value(8,true);CHECK(native_linux_get_unaligned_be64_checked_v1(raw,sizeof(raw),1,b.data,8)==0&&!memcmp(b.data,&v,8)&&tail(8)&&canary());
 for(size_t i=0;i<RESERVE;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)2;
 return NULL;
}
static bool guard_fault(unsigned char *p){pid_t child=fork();if(child<0)return false;if(child==0){*(volatile unsigned char*)p=1;_exit(0);}int status;if(waitpid(child,&status,0)!=child)return false;return WIFSIGNALED(status)&&WTERMSIG(status)==SIGSEGV;}
int main(void){
 struct rlimit lim={0,0};if(setrlimit(RLIMIT_CORE,&lim))return 2;
 long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,STACK_BYTES+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED)return 4;stack_base=region+page;if(mprotect(stack_base,STACK_BYTES,PROT_READ|PROT_WRITE))return 5;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,STACK_BYTES))return 6;
 void *addr;size_t n;if(pthread_attr_getstack(&attr,&addr,&n)||addr!=stack_base||n!=STACK_BYTES)return 7;
 pthread_t th;void *rc;if(pthread_create(&th,&attr,worker,NULL)||pthread_join(th,&rc))return 8;
 pthread_attr_destroy(&attr);if(rc){fprintf(stderr,"ordinary worker line %lu calls %u\n",(unsigned long)(uintptr_t)rc,calls);return 9;}
 if(calls!=75||!guard_fault(region)||!guard_fault(region+page+STACK_BYTES))return 10;
 if(munmap(region,STACK_BYTES+2*page))return 11;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":75,\"guard_faults\":2}\n");return 0;
}

// SPDX-License-Identifier: GPL-2.0-only
/* Freestanding target test transcript only; the two syscalls write bounded test output and exit. */
#include "model.h"
#if KIND==0
extern u32 native_hia_neutral_i386_chain_v1(u32);
static u32 results[1288];
static int check(unsigned i,u32 x){u32 a=native_hia_neutral_i386_chain_v1(x),b=evaluate(x);results[i]=a;return a==b;}
#elif KIND==1
extern u32 native_hia_neutral_i386_branch_v1(u32);
static u32 results[1291];
static int check(unsigned i,u32 x){u32 a=native_hia_neutral_i386_branch_v1(x),b=evaluate(x);results[i]=a;return a==b;}
#else
extern u64 native_hia_neutral_i386_loop_v1(u32,u32);
static u64 results[9880];
static int check(unsigned i,u32 x,u32 n){u64 a=native_hia_neutral_i386_loop_v1(x,n),b=evaluate(x,n);results[i]=a;return a==b;}
#endif
static int compute(void){
 const u32 edges[]={0,1,0xffffffffU,0x80000000U,0x7fffffffU,0xdeadbeefU,0x01020304U,0x5555aaaaU};
 unsigned index=0;u32 x=0x98134abU;
#if KIND==2
 for(unsigned k=0;k<19;k++){
  u32 n=k==18?0xffffffffU:k;
  for(unsigned i=0;i<8;i++)if(!check(index++,edges[i],n))return 1;
  for(unsigned i=0;i<256;i++)if(!check(index++,i,n))return 1;
  for(unsigned i=0;i<256;i++){x^=x<<13;x^=x>>17;x^=x<<5;if(!check(index++,x,n))return 1;}
 }
#else
 for(unsigned i=0;i<8;i++)if(!check(index++,edges[i]))return 1;
#if KIND==1
 if(!check(index++,threshold-1U)||!check(index++,threshold)||!check(index++,threshold+1U))return 1;
#endif
 for(unsigned i=0;i<256;i++)if(!check(index++,i))return 1;
 for(unsigned i=0;i<1024;i++){x^=x<<13;x^=x>>17;x^=x<<5;if(!check(index++,x))return 1;}
#endif
 return index!=sizeof(results)/sizeof(*results);
}
static int write_out(const void *p,unsigned int n){int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;}
__attribute__((noreturn)) void _start(void){
 unsigned status=compute()?2:0;
 const unsigned char *p=(const unsigned char*)results;unsigned n=sizeof(results);
 if(!status)while(n){int k=write_out(p,n);if(k<=0){status=3;break;}p+=k;n-=k;}
 __asm__ volatile("int $0x80"::"a"(1),"b"(status):"memory");__builtin_unreachable();
}

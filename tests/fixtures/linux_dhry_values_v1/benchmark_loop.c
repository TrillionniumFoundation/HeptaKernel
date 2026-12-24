// SPDX-License-Identifier: GPL-2.0-only
/* Original Dhrystone loop only, local synthetic benchmark storage, no kernel timer/allocation. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <signal.h>
#include "types.inc"
static int Int_Glob;
static char Ch_1_Glob,Ch_2_Glob;
static Boolean Bool_Glob;
static Rec_Pointer Ptr_Glob,Next_Ptr_Glob;
static int Arr_1_Glob[50],Arr_2_Glob[50][50];
static Rec_Type rec_a,rec_b;
static unsigned calls;
#include "original_string.inc"
#if HOST_NATIVE
extern uint64_t native_linux_dhry_proc2_supplied_v1(int64_t,int64_t,uint64_t);
extern uint64_t native_linux_dhry_proc4_supplied_v1(uint64_t,uint64_t);
extern uint64_t native_linux_dhry_proc5_supplied_v1(void);
extern uint64_t native_linux_dhry_proc6_supplied_v1(uint64_t,int64_t);
extern uint64_t native_linux_dhry_proc7_supplied_v1(int64_t,int64_t);
extern uint64_t native_linux_dhry_proc8_supplied_v1(void*,uint64_t,int64_t,int64_t);
extern uint64_t native_linux_dhry_func1_supplied_v1(uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_dhry_func2_supplied_v1(const void*,uint64_t,const void*,uint64_t,int64_t,uint64_t);
extern uint64_t native_linux_dhry_proc1_supplied_two_records_v1(void*,uint64_t,int64_t);
static void store32(unsigned char*p,uint32_t v){memcpy(p,&v,4);}
static uint32_t load32(const unsigned char*p){uint32_t v;memcpy(&v,p,4);return v;}
static void serialize(const Rec_Type*r,unsigned char*p){if(r->Ptr_Comp!=Ptr_Glob&&r->Ptr_Comp!=Next_Ptr_Glob&&!(r==Next_Ptr_Glob&&!r->Ptr_Comp))abort();store32(p,r->Ptr_Comp==Next_Ptr_Glob);store32(p+4,r->Discr);store32(p+8,r->variant.var_1.Enum_Comp);store32(p+12,(uint32_t)r->variant.var_1.Int_Comp);memcpy(p+16,r->variant.var_1.Str_Comp,31);}
static void deserialize(Rec_Type*r,const unsigned char*p){r->Ptr_Comp=load32(p)?Next_Ptr_Glob:Ptr_Glob;r->Discr=load32(p+4);r->variant.var_1.Enum_Comp=load32(p+8);r->variant.var_1.Int_Comp=(int32_t)load32(p+12);memcpy(r->variant.var_1.Str_Comp,p+16,31);}
static void Proc_2(One_Fifty*p){uint64_t x=native_linux_dhry_proc2_supplied_v1(*p,Int_Glob,(unsigned char)Ch_1_Glob);if(x>UINT32_MAX)abort();*p=(int32_t)x;calls++;}
static void Proc_4(void){uint64_t x=native_linux_dhry_proc4_supplied_v1((unsigned char)Ch_1_Glob,(uint32_t)Bool_Glob);if(x>>40)abort();Bool_Glob=(int32_t)x;Ch_2_Glob=(char)(x>>32);calls++;}
static void Proc_5(void){uint64_t x=native_linux_dhry_proc5_supplied_v1();if(x>>40)abort();Bool_Glob=(int32_t)x;Ch_1_Glob=(char)(x>>32);calls++;}
static void Proc_6(Enumeration e,Enumeration*out){uint64_t x=native_linux_dhry_proc6_supplied_v1(e,Int_Glob);if(x>4)abort();*out=x;calls++;}
static void Proc_7(One_Fifty a,One_Fifty b,One_Fifty*out){uint64_t x=native_linux_dhry_proc7_supplied_v1(a,b);if(x>UINT32_MAX)abort();*out=(int32_t)x;calls++;}
static unsigned char arrays[10200];
static void Proc_8(Arr_1_Dim a,Arr_2_Dim b,int x,int y){memcpy(arrays,a,200);memcpy(arrays+200,b,10000);uint64_t z=native_linux_dhry_proc8_supplied_v1(arrays,sizeof(arrays),x,y);if(z!=5)abort();Int_Glob=(int)z;memcpy(a,arrays,200);memcpy(b,arrays+200,10000);calls++;}
static Enumeration Func_1(Capital_Letter a,Capital_Letter b){uint64_t x=native_linux_dhry_func1_supplied_v1((unsigned char)a,(unsigned char)b,(unsigned char)Ch_1_Glob);if(x>>40||(uint32_t)x>4)abort();Ch_1_Glob=(char)(x>>32);calls++;return (Enumeration)(uint32_t)x;}
static Boolean Func_2(Str_30 a,Str_30 b){uint64_t x=native_linux_dhry_func2_supplied_v1(a,31,b,31,Int_Glob,(unsigned char)Ch_1_Glob);if(x>>48||(x&255)>1)abort();Int_Glob=(int32_t)(x>>8);Ch_1_Glob=(char)(x>>40);calls++;return (Boolean)(x&255);}
static void Proc_1(Rec_Pointer p){unsigned char records[94];if(p!=Ptr_Glob)abort();serialize(Ptr_Glob,records);serialize(Next_Ptr_Glob,records+47);if(native_linux_dhry_proc1_supplied_two_records_v1(records,94,Int_Glob))abort();deserialize(Ptr_Glob,records);deserialize(Next_Ptr_Glob,records+47);calls++;}
#else
#include "original_helpers.inc"
#endif
static void emit(const void*p,size_t n){if(fwrite(p,1,n,stdout)!=n)abort();}
static int bench(int n)
{
 One_Fifty Int_1_Loc=0,Int_2_Loc=0,Int_3_Loc=0;char Ch_Index;Enumeration Enum_Loc=Ident_1;
 Str_30 Str_1_Loc={0},Str_2_Loc={0};int Run_Index,Number_Of_Runs=n;
 memset(&rec_a,0,sizeof(rec_a));memset(&rec_b,0,sizeof(rec_b));memset(Arr_1_Glob,0,sizeof(Arr_1_Glob));memset(Arr_2_Glob,0,sizeof(Arr_2_Glob));Int_Glob=0;Bool_Glob=0;Ch_1_Glob=0;Ch_2_Glob=0;
 Ptr_Glob=&rec_a;Next_Ptr_Glob=&rec_b;calls=0;
 #include "original_init.inc"
 #include "original_loop.inc"
 if(Int_Glob!=5||Bool_Glob!=1||Ch_1_Glob!='A'||Ch_2_Glob!='B'||Arr_1_Glob[8]!=7||Arr_2_Glob[8][7]!=n+10||
    Ptr_Glob->Ptr_Comp!=Next_Ptr_Glob||Next_Ptr_Glob->Ptr_Comp!=Next_Ptr_Glob||Ptr_Glob->Discr!=0||Next_Ptr_Glob->Discr!=0||
    Ptr_Glob->variant.var_1.Enum_Comp!=2||Next_Ptr_Glob->variant.var_1.Enum_Comp!=1||
    Ptr_Glob->variant.var_1.Int_Comp!=17||Next_Ptr_Glob->variant.var_1.Int_Comp!=18||
    strcmp(Ptr_Glob->variant.var_1.Str_Comp,"DHRYSTONE PROGRAM, SOME STRING")||strcmp(Next_Ptr_Glob->variant.var_1.Str_Comp,"DHRYSTONE PROGRAM, SOME STRING")||
    Int_1_Loc!=5||Int_2_Loc!=13||Int_3_Loc!=7||Enum_Loc!=1||strcmp(Str_1_Loc,"DHRYSTONE PROGRAM, 1'ST STRING")||strcmp(Str_2_Loc,"DHRYSTONE PROGRAM, 2'ND STRING"))return 1;
#if HOST_NATIVE
 if(calls!=(unsigned)n*9)return 2;
#endif
 uint32_t vals[]={n,Int_Glob,Bool_Glob,(unsigned char)Ch_1_Glob,(unsigned char)Ch_2_Glob,1,Ptr_Glob->Discr,Ptr_Glob->variant.var_1.Enum_Comp,Ptr_Glob->variant.var_1.Int_Comp,1,Next_Ptr_Glob->Discr,Next_Ptr_Glob->variant.var_1.Enum_Comp,Next_Ptr_Glob->variant.var_1.Int_Comp,Int_1_Loc,Int_2_Loc,Int_3_Loc,Enum_Loc};
 emit(vals,sizeof(vals));emit(Arr_1_Glob,sizeof(Arr_1_Glob));emit(Arr_2_Glob,sizeof(Arr_2_Glob));emit(Ptr_Glob->variant.var_1.Str_Comp,31);emit(Next_Ptr_Glob->variant.var_1.Str_Comp,31);emit(Str_1_Loc,31);emit(Str_2_Loc,31);return 0;
}
static unsigned char *stack_base;
static void *worker(void*unused){
 (void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)9;
 int rows[]={1,2,3,16,128,1024};for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++)if(bench(rows[i]))return(void*)7;
 for(unsigned i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)8;return NULL;
}
static bool guard_fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char*region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(region==MAP_FAILED)return 4;stack_base=region+page;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE))return 5;pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 6;
 void*addr;size_t size;if(pthread_attr_getstack(&attr,&addr,&size)||addr!=stack_base||size!=16384)return 7;pthread_t thread;void*rc;
 if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 8;pthread_attr_destroy(&attr);if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 9;}
 if(!guard_fault(region)||!guard_fault(region+page+16384))return 10;return munmap(region,16384+2*page)!=0;
}

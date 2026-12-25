// SPDX-License-Identifier: GPL-2.0-only
/* Freestanding original benchmark arithmetic loop, fixed local synthetic records. */
typedef unsigned int u32;typedef unsigned char u8;typedef __SIZE_TYPE__ size_t;
#define true 1
#define false 0
_Static_assert(sizeof(int)==4,"original 32-bit int");
_Static_assert(sizeof(long)==TARGET_WIDTH/8,"actual requested ABI");
#include "types.inc"
static int Int_Glob;
static char Ch_1_Glob,Ch_2_Glob;
static Boolean Bool_Glob;
static Rec_Pointer Ptr_Glob,Next_Ptr_Glob;
static int Arr_1_Glob[50],Arr_2_Glob[50][50];
static Rec_Type rec_a,rec_b;
void *memset(void*p,int c,size_t n){u8*q=p;for(size_t i=0;i<n;i++)q[i]=(u8)c;return p;}
void *memcpy(void*p,const void*q,size_t n){u8*d=p;const u8*s=q;for(size_t i=0;i<n;i++)d[i]=s[i];return p;}
#include "original_string.inc"
#include "original_helpers.inc"
static int fixed_string(const char*a,const char*b){for(unsigned i=0;i<31;i++){if(a[i]!=b[i])return 0;if(!b[i]){for(unsigned j=i+1;j<31;j++)if(a[j])return 0;return 1;}}return 0;}
static int bench(int n)
{
 One_Fifty Int_1_Loc=0,Int_2_Loc=0,Int_3_Loc=0;char Ch_Index;Enumeration Enum_Loc=Ident_1;
 Str_30 Str_1_Loc={0},Str_2_Loc={0};int Run_Index,Number_Of_Runs=n;
 memset(&rec_a,0,sizeof(rec_a));memset(&rec_b,0,sizeof(rec_b));memset(Arr_1_Glob,0,sizeof(Arr_1_Glob));memset(Arr_2_Glob,0,sizeof(Arr_2_Glob));Int_Glob=0;Bool_Glob=0;Ch_1_Glob=0;Ch_2_Glob=0;Ptr_Glob=&rec_a;Next_Ptr_Glob=&rec_b;
 #include "original_init.inc"
 #include "original_loop.inc"
 if(Int_Glob!=5||Bool_Glob!=1||Ch_1_Glob!='A'||Ch_2_Glob!='B'||Ptr_Glob->Ptr_Comp!=Next_Ptr_Glob||Next_Ptr_Glob->Ptr_Comp!=Next_Ptr_Glob||
    Ptr_Glob->Discr!=0||Next_Ptr_Glob->Discr!=0||Ptr_Glob->variant.var_1.Enum_Comp!=2||Next_Ptr_Glob->variant.var_1.Enum_Comp!=1||
    Ptr_Glob->variant.var_1.Int_Comp!=17||Next_Ptr_Glob->variant.var_1.Int_Comp!=18||Int_1_Loc!=5||Int_2_Loc!=13||Int_3_Loc!=7||Enum_Loc!=1||
    !fixed_string(Ptr_Glob->variant.var_1.Str_Comp,"DHRYSTONE PROGRAM, SOME STRING")||!fixed_string(Next_Ptr_Glob->variant.var_1.Str_Comp,"DHRYSTONE PROGRAM, SOME STRING")||
    !fixed_string(Str_1_Loc,"DHRYSTONE PROGRAM, 1'ST STRING")||!fixed_string(Str_2_Loc,"DHRYSTONE PROGRAM, 2'ND STRING"))return 1;
 for(unsigned i=0;i<50;i++){int e=(i==8||i==9)?7:i==38?8:0;if(Arr_1_Glob[i]!=e)return 2;}
 for(unsigned i=0;i<50;i++)for(unsigned j=0;j<50;j++){
    int e=0;if(i==8&&j==7)e=n+10+WRONG_EXPECTED;if(i==8&&(j==8||j==9))e=8;if(i==28&&j==8)e=7;if(Arr_2_Glob[i][j]!=e)return 2;
 }
 return 0;
}
void _start(void)
{
 const int runs[]={1,2,3,16,128,1024};int result=0;for(unsigned i=0;i<sizeof(runs)/sizeof(runs[0]);i++)if((result=bench(runs[i])))break;
#if defined(__sparc__) && TARGET_WIDTH == 64
 register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");
#elif defined(__sparc__)
 register int g1 __asm__("g1")=1;register int o0 __asm__("o0")=result;__asm__ volatile("ta 0x10"::"r"(g1),"r"(o0):"memory");
#elif defined(__i386__)
 __asm__ volatile("int $0x80"::"a"(1),"b"(result):"memory");
#else
#error unsupported reference target
#endif
 __builtin_unreachable();
}

/* SPDX-License-Identifier: GPL-2.0-only */
/* Input-only raw Linux brk observer. No libc and no expected return table. */
typedef unsigned long u64;
typedef long i64;
typedef unsigned char u8;
_Static_assert(sizeof(u64)==8 && sizeof(int)==4,"x86-64 ABI");
#define PAGE 4096UL
#define HBASE 0x40008000UL
#define HEND 0x40048000UL
#define ABASE 0x40200000UL
#define DONE 0x7fff0001UL
static u64 input[8+41*4],record[16],global_header[16];
static u8 buffer[4096],uts[390];
static u64 base,anonymous,current,index,has_anon;
static volatile u64 fault_active,fault_seen,fault_signal,fault_code,fault_address,fault_error,fault_rip;
extern u8 __data_start[],__data_end[],linux_probe_fault[],linux_probe_resume[],signal_restorer[];
static i64 call(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e,i64 f){
 register i64 r10 __asm__("r10")=d;
 register i64 r8 __asm__("r8")=e;
 register i64 r9 __asm__("r9")=f;
 __asm__ volatile("syscall":"+a"(n):"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
 return n;
}
static __attribute__((noreturn)) void finish(int code){call(60,code,0,0,0,0,0);for(;;)__asm__ volatile("ud2");}
static void need(int yes){if(!yes)finish(125);}
static void receive(void *data,u64 bytes){
 u8 *p=data;
 while(bytes){i64 n=call(0,0,(i64)p,bytes,0,0,0);need(n>0 && (u64)n<=bytes);p+=n;bytes-=n;}
}
static void emit(const void *data,u64 bytes){
 const u8 *p=data;
 while(bytes){i64 n=call(1,1,(i64)p,bytes,0,0,0);need(n>0 && (u64)n<=bytes);p+=n;bytes-=n;}
}
static u64 magic(const char *s){u64 v=0;for(u64 i=0;i<8;i++)v|=(u64)(u8)s[i]<<(i*8);return v;}
static u64 address(u64 logical){
 if(logical>=HBASE && logical<HEND)return base+(logical-HBASE);
 if(logical>=ABASE && logical<ABASE+64*PAGE){need(has_anon);return anonymous+(logical-ABASE);}
 finish(125);
}
static void signal_handler(int number,void *info,void *context){
 /* Linux x86-64 ucontext: five header words followed by 23 greg words.
  * REG_RIP=16, REG_ERR=19, REG_CR2=22; siginfo fault address is word 2. */
 u64 *uc=context;int *si=info;
 need(number==11 && fault_active && uc[5+16]==(u64)linux_probe_fault);
 fault_seen=1;fault_signal=(unsigned)number;fault_code=(unsigned)si[2];
 fault_address=((u64 *)info)[2];fault_error=uc[5+19];fault_rip=uc[5+16];
 need(uc[5+22]==fault_address);
 uc[5+16]=(u64)linux_probe_resume;
}
static __attribute__((noinline,noclone)) void probe(u64 pointer){
 __asm__ volatile(".global linux_probe_fault\nlinux_probe_fault:\nmovzbq (%0),%%rax\n"
                  ".global linux_probe_resume\nlinux_probe_resume:\n"::"r"(pointer):"rax","memory");
}
static void observe(u64 kind,u64 step,u64 nr,u64 result){
 u64 pages=current>base?(current-base+PAGE-1)/PAGE:0;
 record[0]=magic("BRKREC01");record[1]=index++;record[2]=kind;record[3]=step;
 record[4]=nr;record[5]=result;record[6]=current;record[7]=fault_rip;record[8]=pages;
 record[9]=anonymous;record[10]=fault_signal;record[11]=fault_code;
 record[12]=fault_address;record[13]=fault_error;record[14]=pages*PAGE;record[15]=has_anon?2*PAGE:0;
 emit(record,sizeof(record));need(pages<=64);
 emit(buffer,sizeof(buffer));emit((void *)base,pages*PAGE);
 if(has_anon){emit((void *)anonymous,PAGE);emit((void *)(anonymous+2*PAGE),PAGE);}
}
__attribute__((noreturn)) void observer_main(void){
 receive(input,64);need(input[0]==magic("BRKPLN01") && input[1]>=1 && input[1]<=41);
 for(u64 i=2;i<8;i++)need(input[i]==0);
 u64 count=input[1];receive(input+8,count*32);
 u8 extra;need(call(0,0,(i64)&extra,1,0,0,0)==0);
 for(u64 i=0;i<count;i++){
  u64 *r=input+8+4*i;need(r[0]<=3);
  if(r[0]==0)need(r[2]==0 && r[3]==0);
  if(r[0]==1)need(r[2]<=255 && r[3]>=1 && r[3]<=PAGE);
  if(r[0]==2)need(r[2]>=1 && r[2]<=PAGE && r[3]==0);
  if(r[0]==3)need(r[2]==0 && r[3]==0);
  if(r[0] && r[1]>=ABASE && r[1]<ABASE+64*PAGE)has_anon=1;
 }
 need(call(63,(i64)uts,0,0,0,0,0)==0);
 base=(u64)call(12,0,0,0,0,0,0);need((i64)base>0 && base%PAGE==0);current=base;
 if(has_anon){
  anonymous=(u64)call(9,0,3*PAGE,3,0x22,-1,0);need((i64)anonymous>0 && anonymous%PAGE==0);
  need(call(11,anonymous+PAGE,PAGE,0,0,0,0)==0);
  for(u64 i=0;i<PAGE;i++){((u8 *)anonymous)[i]=0xa5;((u8 *)(anonymous+2*PAGE))[i]=0xa5;}
 }
 u64 old_limit[2],new_limit[2],observed_limit[2];
 need(call(302,0,2,0,(i64)old_limit,0,0)==0);
 u64 data_bytes=(u64)(__data_end-__data_start);
 new_limit[0]=data_bytes+32*PAGE;new_limit[1]=old_limit[1];need(new_limit[0]<=new_limit[1]);
 need(call(302,0,2,(i64)new_limit,0,0,0)==0);
 need(call(302,0,2,0,(i64)observed_limit,0,0)==0 && observed_limit[0]==new_limit[0] && observed_limit[1]==new_limit[1]);
 u64 action[4]={(u64)signal_handler,0x04000004UL,(u64)signal_restorer,0};
 need(call(13,11,(i64)action,0,8,0,0)==0);
 global_header[0]=magic("BRKLIN01");global_header[1]=1;global_header[2]=count;
 global_header[3]=64+count*32;global_header[4]=sizeof(uts);global_header[5]=PAGE;
 global_header[6]=64;global_header[7]=has_anon;global_header[8]=base;global_header[9]=anonymous;
 global_header[10]=data_bytes;global_header[11]=new_limit[0];global_header[12]=observed_limit[0];
 global_header[13]=old_limit[0];global_header[14]=old_limit[1];global_header[15]=1;
 emit(global_header,sizeof(global_header));emit(uts,sizeof(uts));emit(input,64+count*32);
 for(u64 step=0;step<count;step++){
  u64 *r=input+8+4*step,kind=r[0],a=r[1],b=r[2],c=r[3];
  if(kind==0){
   u64 requested=a==0?0:base+(a-HBASE);
   u64 result=(u64)call(12,requested,0,0,0,0,0);
   if((i64)result>=0)current=result;
   observe(2,step,12,result);
  }else if(kind==1){
   u8 *p=(u8 *)address(a);for(u64 i=0;i<c;i++)p[i]=(u8)b;
  }else if(kind==2){
   const u8 *p=(const u8 *)address(a);for(u64 i=0;i<b;i++)buffer[i]=p[i];
  }else{
   fault_active=1;fault_seen=0;probe(address(a));fault_active=0;
   observe(3,step,14,fault_seen?fault_error:0);
  }
 }
 observe(4,count,DONE,0);emit("BRKEND01",8);finish(0);
}
__asm__(".global signal_restorer\n.type signal_restorer,@function\nsignal_restorer:\nmov $15,%eax\nsyscall\nud2\n"
        ".global _start\n.type _start,@function\n_start:\nxor %rbp,%rbp\nand $-16,%rsp\ncall observer_main\nud2\n");

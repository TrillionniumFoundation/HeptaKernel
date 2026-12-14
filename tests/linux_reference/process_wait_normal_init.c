/* SPDX-License-Identifier: GPL-2.0-only */
/* Normal single-parent/single-child Linux wait4 reference. */
typedef unsigned long u64;
struct status_buffer {u64 before[8]; unsigned char value[8]; u64 after[8];};
static struct status_buffer live_status,terminal_status,reaped_status;
static unsigned char uts[390];
static u64 wait_calls,fork_calls,reaped_children,parent_pid;
static int guest,ports;
static long call(long n,long a,long b,long c,long d,long e,long f){
 register long r10 __asm__("r10")=d;register long r8 __asm__("r8")=e;register long r9 __asm__("r9")=f;
 __asm__ volatile("syscall":"+a"(n):"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return n;}
static void fill(void *p,u64 n){unsigned char *b=p;while(n--)*b++=0xa5;}
static __attribute__((noreturn)) void finish(int ok){
 if(ports)__asm__ volatile("outl %%eax,%%dx"::"a"(ok?0x10:0x11),"d"((unsigned short)0xf4));
 if(!guest)call(60,ok?0:1,0,0,0,0,0);
 for(;;)call(34,0,0,0,0,0,0);}
static void text(const char *s){u64 n=0;while(s[n])n++;
 while(n){long r=call(1,guest?1:2,(long)s,n,0,0,0);if(r<=0)break;s+=r;n-=r;}}
static void need(int ok,const char *what){if(!ok){text("HEPTAKERNEL_WAIT_NORMAL FAIL ");text(what);text("\n");finish(0);}}
static void emit(const void *s,u64 n){const unsigned char *b=s;
 if(guest){while(n--){__asm__ volatile("outb %0,$0xe8"::"a"(*b));b++;}}
 else while(n){long r=call(1,1,(long)b,n,0,0,0);need(r>0,"write");b+=r;n-=r;}}
static void read_exact(long fd,void *p,u64 n){unsigned char *b=p;
 while(n){long r=call(0,fd,(long)b,n,0,0,0);need(r>0,"input");b+=r;n-=r;}}
static long wait_normal(long pid,struct status_buffer *status,u64 options){
 wait_calls++;return call(61,pid,(long)status->value,options,0,0,0);}
static void one(u64 index,const u64 *input){
 need(input[1]<=1&&(input[2]&0xffffffffUL)==0,"normal-request");
 int channel[2];need(call(22,(long)channel,0,0,0,0,0)==0,"pipe");
 fork_calls++;long child=call(57,0,0,0,0,0,0);need(child>=0,"fork");
 if(child==0){
  unsigned char signal=0;call(3,channel[1],0,0,0,0,0);
  long received=call(0,channel[0],(long)&signal,1,0,0,0);
  call(3,channel[0],0,0,0,0,0);
  call(60,received==1&&signal==0x5a?(long)input[0]:252,0,0,0,0,0);
  for(;;)call(34,0,0,0,0,0,0);
 }
 need(call(3,channel[0],0,0,0,0,0)==0,"parent-close-read");
 fill(&live_status,sizeof(live_status));fill(&terminal_status,sizeof(terminal_status));fill(&reaped_status,sizeof(reaped_status));
 long selected=input[1]?child:-1;
 long live=wait_normal(selected,&live_status,input[2]|1);
 unsigned char signal=0x5a;need(call(1,channel[1],(long)&signal,1,0,0,0)==1,"release-child");
 need(call(3,channel[1],0,0,0,0,0)==0,"parent-close-write");
 long terminal=wait_normal(selected,&terminal_status,input[2]);
 long reaped=wait_normal(selected,&reaped_status,input[2]|1);
 if(terminal==child)reaped_children++;
 u64 metadata[9]={index,input[0],input[1],input[2],(u64)child,parent_pid,(u64)live,(u64)terminal,(u64)reaped};
 emit(metadata,sizeof(metadata));emit(&live_status,sizeof(live_status));
 emit(&terminal_status,sizeof(terminal_status));emit(&reaped_status,sizeof(reaped_status));
}
__attribute__((noreturn)) void probe_main(void){
 parent_pid=call(39,0,0,0,0,0,0);guest=parent_pid==1;long input=0;
 if(guest){long console=call(257,-100,(long)"/dev/console",2,0,0,0);if(console<0)finish(0);
  for(int i=0;i<3;i++)need(call(33,console,i,0,0,0,0)==i,"console");
  if(console>2)need(call(3,console,0,0,0,0,0)==0,"console-close");
  need(call(173,0xf4,4,1,0,0,0)==0,"exit-port");ports=1;
  need(call(173,0xe8,1,1,0,0,0)==0,"record-port");
  input=call(257,-100,(long)"/cases.bin",0,0,0,0);need(input>=0,"cases");}
 need(call(63,(long)uts,0,0,0,0,0)==0,"uname");
 unsigned char magic[8];u64 head[4];read_exact(input,magic,8);read_exact(input,head,sizeof(head));
 const char expected[8]="WTREQ001";for(unsigned i=0;i<8;i++)need(magic[i]==(unsigned char)expected[i],"magic");
 need(head[0]==1&&head[1]==64&&head[2]==24&&head[3]==0,"header");
 u64 observed[5]={1,head[1],480,sizeof(live_status),sizeof(uts)};
 emit("WTOBS001",8);emit(observed,sizeof(observed));emit(uts,sizeof(uts));
 for(u64 i=0;i<head[1];i++){u64 q[3];read_exact(input,q,sizeof(q));one(i,q);}
 unsigned char extra;need(call(0,input,(long)&extra,1,0,0,0)==0,"input-extra");
 u64 totals[3]={fork_calls,wait_calls,reaped_children};emit(totals,sizeof(totals));emit("WTEND001",8);
 text("HEPTAKERNEL_WAIT_NORMAL COMPLETE\n");finish(1);
}
__asm__(".global _start\n.type _start,@function\n_start:\nxor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\n1: jmp 1b\n");

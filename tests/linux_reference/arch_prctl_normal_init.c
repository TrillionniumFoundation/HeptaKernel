/* SPDX-License-Identifier: GPL-2.0-only */
/* Normal FS/GS requests; GET writes only allocated buffers.
 * Linux reference observer, not the HeptaKernel syscall backend. */
typedef unsigned long u64;
extern u64 native_disk_init_arch_prctl_plan(const void *,u64,const void *,u64,void *,u64);
extern u64 native_disk_init_arch_prctl_validate(const void *,u64,const void *,u64,const void *,u64);
extern u64 native_reference_fs_selector(void);
extern u64 native_reference_gs_selector(void);
struct request {u64 before[8],words[2],after[8];};
struct snapshot {u64 before[8],words[4],after[8];};
struct plan {u64 before[8],words[20],after[8];};
struct destination {u64 before[8],word,after[8];};
static struct request request;
static struct snapshot snapshot;
static struct plan plan;
static struct destination destination;
static unsigned char uts[390];
static u64 arch_calls,selector_calls,plan_calls,validate_calls;
static int guest,ports;
static long call(long n,long a,long b,long c,long d,long e,long f){
 register long r10 __asm__("r10")=d;register long r8 __asm__("r8")=e;register long r9 __asm__("r9")=f;
 __asm__ volatile("syscall":"+a"(n):"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return n;}
static long arch(u64 option,u64 argument){arch_calls++;return call(158,option,argument,0,0,0,0);}
static void fill(void *p,u64 n){unsigned char *b=p;while(n--)*b++=0xa5;}
static __attribute__((noreturn)) void finish(int ok){
 if(ports)__asm__ volatile("outl %%eax,%%dx"::"a"(ok?0x10:0x11),"d"((unsigned short)0xf4));
 if(!guest)call(60,ok?0:1,0,0,0,0,0);
 for(;;)call(34,0,0,0,0,0,0);}
static void text(const char *s){u64 n=0;while(s[n])n++;
 while(n){long r=call(1,guest?1:2,(long)s,n,0,0,0);if(r<=0)break;s+=r;n-=r;}}
static void need(int ok,const char *what){if(!ok){text("HEPTAKERNEL_TLS_NORMAL FAIL ");text(what);text("\n");finish(0);}}
static void emit(const void *s,u64 n){const unsigned char *b=s;
 if(guest){while(n--){__asm__ volatile("outb %0,$0xe8"::"a"(*b));b++;}}
 else while(n){long r=call(1,1,(long)b,n,0,0,0);need(r>0,"write");b+=r;n-=r;}}
static void read_exact(long fd,void *p,u64 n){unsigned char *b=p;
 while(n){long r=call(0,fd,(long)b,n,0,0,0);need(r>0,"input");b+=r;n-=r;}}
static void state(u64 *words){
 need(arch(0x1003,(u64)&words[0])==0,"get-fs-snapshot");
 need(arch(0x1004,(u64)&words[1])==0,"get-gs-snapshot");
 words[2]=native_reference_fs_selector();words[3]=native_reference_gs_selector();selector_calls+=2;}
static void one(u64 index,const u64 *input){
 u64 option=input[0]&0xffffffffUL;need(option>=0x1001&&option<=0x1004,"option");
 int get=option==0x1003||option==0x1004;
 need(get?input[1]==0:input[1]<0x7ffffffff000UL,"normal-address-domain");
 fill(&request,sizeof(request));fill(&snapshot,sizeof(snapshot));fill(&plan,sizeof(plan));fill(&destination,sizeof(destination));
 u64 before[4],after[4];state(before);u64 argument=get?(u64)&destination.word:input[1];
 request.words[0]=input[0];request.words[1]=argument;for(unsigned i=0;i<4;i++)snapshot.words[i]=before[i];
 u64 result_plan=native_disk_init_arch_prctl_plan(request.words,16,snapshot.words,32,plan.words,160);plan_calls++;
 u64 result_validate=native_disk_init_arch_prctl_validate(request.words,16,snapshot.words,32,plan.words,160);validate_calls++;
 long result=arch(input[0],argument);state(after);
 u64 meta[10]={index,input[0],argument,before[0],before[1],before[2],before[3],result_plan,result_validate,(u64)result};
 emit(meta,sizeof(meta));emit(&request,sizeof(request));emit(&snapshot,sizeof(snapshot));
 emit(&plan,sizeof(plan));emit(&destination,sizeof(destination));emit(after,sizeof(after));}
__attribute__((noreturn)) void probe_main(void){
 guest=call(39,0,0,0,0,0,0)==1;long input=0;
 if(guest){long console=call(257,-100,(long)"/dev/console",2,0,0,0);if(console<0)finish(0);
  for(int i=0;i<3;i++)need(call(33,console,i,0,0,0,0)==i,"console");
  if(console>2)need(call(3,console,0,0,0,0,0)==0,"console-close");
  need(call(173,0xf4,4,1,0,0,0)==0,"exit-port");ports=1;
  need(call(173,0xe8,1,1,0,0,0)==0,"record-port");
  input=call(257,-100,(long)"/cases.bin",0,0,0,0);need(input>=0,"cases");}
 need(call(63,(long)uts,0,0,0,0,0)==0,"uname");
 unsigned char magic[8];u64 head[4];read_exact(input,magic,8);read_exact(input,head,sizeof(head));
 const char expected[8]="TLSREQ01";for(unsigned i=0;i<8;i++)need(magic[i]==(unsigned char)expected[i],"magic");
 need(head[0]==1&&head[1]==80&&head[2]==16&&head[3]==0,"header");
 u64 initial[4],final[4];state(initial);
 u64 observed[8]={1,head[1],840,sizeof(request),sizeof(snapshot),sizeof(plan),sizeof(destination),sizeof(uts)};
 emit("TLSOBS01",8);emit(observed,sizeof(observed));emit(uts,sizeof(uts));emit(initial,sizeof(initial));
 for(u64 i=0;i<head[1];i++){u64 q[2];read_exact(input,q,sizeof(q));one(i,q);}
 unsigned char extra;need(call(0,input,(long)&extra,1,0,0,0)==0,"input-extra");
 need(arch(0x1002,initial[0])==0&&arch(0x1001,initial[1])==0,"restore-bases");state(final);
 need(final[0]==initial[0]&&final[1]==initial[1],"restored-bases");
 u64 totals[4]={arch_calls,selector_calls,plan_calls,validate_calls};emit(final,sizeof(final));emit(totals,sizeof(totals));emit("TLSEND01",8);
 text("HEPTAKERNEL_TLS_NORMAL COMPLETE\n");finish(1);}
__asm__(".global _start\n.type _start,@function\n_start:\nxor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\n1: jmp 1b\n");

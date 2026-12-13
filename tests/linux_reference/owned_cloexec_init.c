/* SPDX-License-Identifier: GPL-2.0-only */
/* Raw x86-64 FIOCLEX/FIONCLEX observations; no expected values enter this input. */
typedef unsigned long u64;
#define P 4096UL
#define LOW 0x40210000UL
#define HIGH 0x140210000UL
struct input {u64 nr,kind,fd_high,commands[3],pointer,base,rights[3],size,cursor,flags,target_flags,alias_flags,steps,reserved;};
_Static_assert(sizeof(struct input)==144,"input ABI");
static struct input q;
static unsigned char initial[P],content[P],pattern[3*P],uts[390];
static u64 before_stat[18],after_stat[18],fs[32];
static int guest,ports;
static long call(long n,long a,long b,long c,long d,long e,long f){
 register long r10 __asm__("r10")=d;register long r8 __asm__("r8")=e;register long r9 __asm__("r9")=f;
 __asm__ volatile("syscall":"+a"(n):"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return n;}
static void zero(void *p,u64 n){unsigned char *s=p;while(n--)*s++=0;}
static __attribute__((noreturn)) void finish(int ok){
 if(ports)__asm__ volatile("outl %%eax,%%dx"::"a"(ok?0x10:0x11),"d"((unsigned short)0xf4));
 if(!guest)call(60,ok?0:1,0,0,0,0,0);for(;;)call(34,0,0,0,0,0,0);}
static void text(const char *s){u64 n=0;while(s[n])n++;while(n){long r=call(1,guest?1:2,(long)s,n,0,0,0);if(r<=0)break;s+=r;n-=r;}}
static void need(int ok,const char *s){if(!ok){text("HEPTAKERNEL_CLOEXEC_REFERENCE FAIL ");text(s);text("\n");finish(0);}}
static void emit(const void *s,u64 n){const unsigned char *p=s;
 if(guest){while(n--){__asm__ volatile("outb %0,$0xe8"::"a"(*p));p++;}}
 else while(n){long r=call(1,1,(long)p,n,0,0,0);need(r>0,"output");p+=r;n-=r;}}
static void read_exact(long fd,void *s,u64 n){unsigned char *p=s;while(n){long r=call(0,fd,(long)p,n,0,0,0);need(r>0,"input");p+=r;n-=r;}}
static void fdpath(char *p,u64 fd){const char *s="/proc/self/fd/";unsigned i=0;while(s[i]){p[i]=s[i];i++;}
 char b[24];unsigned n=0;do{b[n++]=(char)('0'+fd%10);fd/=10;}while(fd);while(n)p[i++]=b[--n];p[i]=0;}
static void one(u64 index){
 need(q.kind<=4&&(q.base==LOW||q.base==HIGH)&&q.size<=P&&q.cursor<=0x7fffffffffffffffUL,"shape");
 need((q.fd_high&0xffffffffUL)==0&&(q.flags&~0xc00UL)==0&&q.reserved==0,"options");
 need(q.target_flags<=1&&q.alias_flags<=1&&q.steps>=1&&q.steps<=3,"fd-flags-and-steps");
 for(u64 i=q.steps;i<3;i++)need(q.commands[i]==0,"unused-command");
 for(u64 i=0;i<3;i++)need(q.rights[i]==0||q.rights[i]==1||q.rights[i]==3||q.rights[i]==4,"rights");
 for(u64 i=0;i<3*P;i++)pattern[i]=(unsigned char)(0xa5+29*i);
 for(u64 i=0;i<q.size;i++)initial[i]=(unsigned char)(97+13*i);
 long backing=call(319,(long)"cloexec-memory-reference",1,0,0,0,0);need(backing>=0,"backing");
 need(call(1,backing,(long)pattern,3*P,0,0,0)==3*P,"memory-seed");
 need(call(9,q.base-P,5*P,0,0x100022,-1,0)==(long)(q.base-P),"guard-no-replace");
 need(call(9,q.base,3*P,3,0x11,backing,0)==(long)q.base,"target-owned-reserve");
 long observe=call(9,0,3*P,1,1,backing,0);need((u64)observe<0x7fffffffffffffffUL&&observe>0,"observer-alias");
 for(u64 i=0;i<3;i++){
  if(q.rights[i]==4)need(call(11,q.base+i*P,P,0,0,0,0)==0,"target-unmap");
  else need(call(10,q.base+i*P,P,q.rights[i],0,0,0)==0,"target-protect");}
 long control=call(319,(long)"cloexec-file-reference",1,0,0,0,0);need(control>=0,"control");
 need(call(1,control,(long)initial,q.size,0,0,0)==(long)q.size,"file-seed");
 char path[48];fdpath(path,(u64)control);long mode=q.kind==1?0:q.kind==2?1:2;
 long fd=call(257,-100,(long)path,mode|q.flags,0,0,0);need(fd>=0,"reopen");
 long alias=call(32,fd,0,0,0,0,0);need(alias>=0,"shared-alias");
 need(call(72,fd,2,q.target_flags,0,0,0)==0,"seed-target-flags");
 need(call(72,alias,2,q.alias_flags,0,0,0)==0,"seed-alias-flags");
 need(call(8,fd,q.cursor,0,0,0,0)==(long)q.cursor,"seek");
 zero(fs,sizeof(fs));need(call(138,control,(long)fs,0,0,0,0)==0,"filesystem");
 u64 target=q.kind==3?~0UL:((u64)fd|q.fd_high);
 if(q.kind==4)need(call(3,fd,0,0,0,0,0)==0,"closed-target");
 u64 case_head[5]={index,target,(u64)alias,(u64)fd,q.steps};
 emit(case_head,sizeof(case_head));emit(&q,sizeof(q));
 for(u64 step=0;step<q.steps;step++){
  long target_before=call(72,fd,1,0,0,0,0),alias_before=call(72,alias,1,0,0,0,0);
  long cursor_before=call(8,alias,0,1,0,0,0),control_before=call(8,control,0,1,0,0,0);
  long flags_before=call(72,alias,3,0,0,0,0);
  need(alias_before>=0&&cursor_before>=0&&control_before>=0&&flags_before>=0,"before-observations");
  zero(before_stat,sizeof(before_stat));zero(after_stat,sizeof(after_stat));
  need(call(5,control,(long)before_stat,0,0,0,0)==0,"before-stat");
  long result=call(q.nr,target,q.commands[step],q.pointer,0,0,0);
  long target_after=call(72,fd,1,0,0,0,0),alias_after=call(72,alias,1,0,0,0,0);
  long cursor_after=call(8,alias,0,1,0,0,0),control_after=call(8,control,0,1,0,0,0);
  long flags_after=call(72,alias,3,0,0,0,0);
  need(alias_after>=0&&cursor_after>=0&&control_after>=0&&flags_after>=0,"after-observations");
  need(call(5,control,(long)after_stat,0,0,0,0)==0,"after-stat");
  u64 size=after_stat[6];need(size<=P,"size-bound");
  need(call(17,control,(long)content,size,0,0,0)==(long)size,"file-readback");
  u64 record[18]={index,step,q.commands[step],(u64)result,(u64)target_before,(u64)target_after,
   (u64)alias_before,(u64)alias_after,(u64)cursor_before,(u64)cursor_after,
   (u64)flags_before,(u64)flags_after,(u64)control_before,(u64)control_after,
   fs[0],size,3*P,sizeof(before_stat)};
  emit(record,sizeof(record));emit(before_stat,sizeof(before_stat));emit(after_stat,sizeof(after_stat));
  emit((void *)observe,3*P);emit(content,size);
 }
 if(q.kind!=4)need(call(3,fd,0,0,0,0,0)==0,"target-close");
 need(call(3,alias,0,0,0,0,0)==0&&call(3,control,0,0,0,0,0)==0,"file-close");
 need(call(11,q.base-P,5*P,0,0,0,0)==0&&call(11,observe,3*P,0,0,0,0)==0,"memory-unmap");
 need(call(3,backing,0,0,0,0,0)==0,"backing-close");
}
__attribute__((noreturn)) void probe_main(void){
 guest=call(39,0,0,0,0,0,0)==1;long input=0;
 if(guest){long console=call(257,-100,(long)"/dev/console",2,0,0,0);if(console<0)finish(0);
  for(int i=0;i<3;i++)need(call(33,console,i,0,0,0,0)==i,"console");if(console>2)need(call(3,console,0,0,0,0,0)==0,"console-close");
  need(call(173,0xf4,4,1,0,0,0)==0,"exit-port");ports=1;need(call(173,0xe8,1,1,0,0,0)==0,"data-port");
  need(call(165,(long)"proc",(long)"/proc",(long)"proc",0,0,0)==0,"proc");
  input=call(257,-100,(long)"/cases.bin",0,0,0,0);need(input>=0,"cases");}
 need(call(63,(long)uts,0,0,0,0,0)==0,"uname");u64 head[5];read_exact(input,head,sizeof(head));const char magic[8]="FCLREQ01";
 for(unsigned i=0;i<8;i++)need(((unsigned char *)head)[i]==(unsigned char)magic[i],"magic");
 need(head[1]==1&&head[2]>0&&head[2]<=512&&head[3]==sizeof(q)&&head[4]==0,"header");
 emit("FCLOBS01",8);u64 header[6]={1,head[2],sizeof(q),3*P,sizeof(before_stat),sizeof(uts)};emit(header,sizeof(header));emit(uts,sizeof(uts));
 for(u64 i=0;i<head[2];i++){read_exact(input,&q,sizeof(q));one(i);}
 unsigned char extra;need(call(0,input,(long)&extra,1,0,0,0)==0,"input-extra");if(guest)need(call(3,input,0,0,0,0,0)==0,"input-close");
 emit("FCLEND01",8);text("HEPTAKERNEL_CLOEXEC_REFERENCE COMPLETE\n");finish(1);}
__asm__(".global _start\n.type _start,@function\n_start:\nxor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");


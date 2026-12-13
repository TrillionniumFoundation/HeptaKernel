/* SPDX-License-Identifier: GPL-2.0-only */
/* Raw x86-64 shared OFD flag and I/O observations; inputs contain no answers. */
typedef unsigned long u64;
struct input {u64 mode,initial_flags,set_arg,fd_high,command_high,kind,operation,offset,cursor,target_flags,alias_flags,reserved;};
_Static_assert(sizeof(struct input)==96,"input ABI");
static struct input q;
static unsigned char initial[64],content[128],pattern[256],uts[390];
static u64 before_stat[18],middle_stat[18],after_stat[18],fs[32];
static int guest,ports;
static long call(long n,long a,long b,long c,long d,long e,long f){
 register long r10 __asm__("r10")=d;register long r8 __asm__("r8")=e;register long r9 __asm__("r9")=f;
 __asm__ volatile("syscall":"+a"(n):"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return n;}
static void zero(void *p,u64 n){unsigned char *s=p;while(n--)*s++=0;}
static __attribute__((noreturn)) void finish(int ok){
 if(ports)__asm__ volatile("outl %%eax,%%dx"::"a"(ok?0x10:0x11),"d"((unsigned short)0xf4));
 if(!guest)call(60,ok?0:1,0,0,0,0,0);for(;;)call(34,0,0,0,0,0,0);}
static void text(const char *s){u64 n=0;while(s[n])n++;while(n){long r=call(1,guest?1:2,(long)s,n,0,0,0);if(r<=0)break;s+=r;n-=r;}}
static void need(int ok,const char *s){if(!ok){text("HEPTAKERNEL_NONBLOCK_REFERENCE FAIL ");text(s);text("\n");finish(0);}}
static void emit(const void *s,u64 n){const unsigned char *p=s;
 if(guest){while(n--){__asm__ volatile("outb %0,$0xe8"::"a"(*p));p++;}}
 else while(n){long r=call(1,1,(long)p,n,0,0,0);need(r>0,"output");p+=r;n-=r;}}
static void read_exact(long fd,void *s,u64 n){unsigned char *p=s;while(n){long r=call(0,fd,(long)p,n,0,0,0);need(r>0,"input");p+=r;n-=r;}}
static void fdpath(char *p,u64 fd){const char *s="/proc/self/fd/";unsigned i=0;while(s[i]){p[i]=s[i];i++;}
 char b[24];unsigned n=0;do{b[n++]=(char)('0'+fd%10);fd/=10;}while(fd);while(n)p[i++]=b[--n];p[i]=0;}
static void one(u64 index){
 need(q.mode<=2&&(q.initial_flags&~0xc00UL)==0&&q.kind<=2&&q.operation<=3,"shape");
 need((q.fd_high&0xffffffffUL)==0&&(q.command_high&0xffffffffUL)==0,"high-words");
 need(q.offset<=64&&q.cursor<=64&&q.target_flags<=1&&q.alias_flags<=1&&q.reserved==0,"options");
 for(u64 i=0;i<64;i++)initial[i]=(unsigned char)(97+13*i);
 for(u64 i=0;i<256;i++)pattern[i]=(unsigned char)(0xa5+29*i);
 pattern[128]='H';pattern[129]='I';pattern[130]='A';
 long control=call(319,(long)"nonblock-file-reference",1,0,0,0,0);need(control>=0,"control");
 need(call(1,control,(long)initial,64,0,0,0)==64,"file-seed");
 char path[48];fdpath(path,(u64)control);
 long fd=call(257,-100,(long)path,q.mode|q.initial_flags,0,0,0);need(fd>=0,"reopen");
 long alias=call(32,fd,0,0,0,0,0);need(alias>=0,"shared-alias");
 need(call(72,fd,2,q.target_flags,0,0,0)==0,"seed-target-flags");
 need(call(72,alias,2,q.alias_flags,0,0,0)==0,"seed-alias-flags");
 need(call(8,alias,q.cursor,0,0,0,0)==(long)q.cursor,"seek");
 u64 target=q.kind==1?~0UL:((u64)fd|q.fd_high);
 if(q.kind==2)need(call(3,fd,0,0,0,0,0)==0,"closed-target");
 u64 record[32]={index,target,(u64)fd,(u64)alias};
 zero(fs,sizeof(fs));need(call(138,control,(long)fs,0,0,0,0)==0,"filesystem");
 record[24]=fs[0];record[25]=64;record[27]=sizeof(pattern);record[28]=sizeof(before_stat);
 for(u64 phase=0;phase<3;phase++){
  if(phase==1)record[4]=(u64)call(72,target,4|q.command_high,q.set_arg,0,0,0);
  if(phase==2){long nr=q.operation==0?0:q.operation==1?1:q.operation==2?17:18;
   record[5]=(u64)call(nr,alias,(long)(pattern+128),3,q.offset,0,0);}
  record[6+phase*2]=(u64)call(72,fd,3,0,0,0,0);
  record[7+phase*2]=(u64)call(72,alias,3,0,0,0,0);
  record[12+phase*2]=(u64)call(72,fd,1,0,0,0,0);
  record[13+phase*2]=(u64)call(72,alias,1,0,0,0,0);
  record[18+phase]=(u64)call(8,alias,0,1,0,0,0);
  record[21+phase]=(u64)call(8,control,0,1,0,0,0);
  u64 *s=phase==0?before_stat:phase==1?middle_stat:after_stat;
  zero(s,sizeof(before_stat));need(call(5,control,(long)s,0,0,0,0)==0,"stat");
 }
 u64 size=after_stat[6];need(size<=sizeof(content),"size-bound");
 need(call(17,control,(long)content,size,0,0,0)==(long)size,"file-readback");
 record[26]=size;record[29]=size;
 emit(&q,sizeof(q));emit(record,sizeof(record));
 emit(before_stat,sizeof(before_stat));emit(middle_stat,sizeof(middle_stat));emit(after_stat,sizeof(after_stat));
 emit(pattern,sizeof(pattern));emit(content,size);
 if(q.kind!=2)need(call(3,fd,0,0,0,0,0)==0,"target-close");
 need(call(3,alias,0,0,0,0,0)==0&&call(3,control,0,0,0,0,0)==0,"file-close");
}
__attribute__((noreturn)) void probe_main(void){
 guest=call(39,0,0,0,0,0,0)==1;long input=0;
 if(guest){long console=call(257,-100,(long)"/dev/console",2,0,0,0);if(console<0)finish(0);
  for(int i=0;i<3;i++)need(call(33,console,i,0,0,0,0)==i,"console");if(console>2)need(call(3,console,0,0,0,0,0)==0,"console-close");
  need(call(173,0xf4,4,1,0,0,0)==0,"exit-port");ports=1;need(call(173,0xe8,1,1,0,0,0)==0,"data-port");
  need(call(165,(long)"proc",(long)"/proc",(long)"proc",0,0,0)==0,"proc");
  input=call(257,-100,(long)"/cases.bin",0,0,0,0);need(input>=0,"cases");}
 need(call(63,(long)uts,0,0,0,0,0)==0,"uname");u64 head[5];read_exact(input,head,sizeof(head));const char magic[8]="NBREQ001";
 for(unsigned i=0;i<8;i++)need(((unsigned char *)head)[i]==(unsigned char)magic[i],"magic");
 need(head[1]==1&&head[2]>0&&head[2]<=1024&&head[3]==sizeof(q)&&head[4]==0,"header");
 emit("NBOBS001",8);u64 header[7]={1,head[2],sizeof(q),32*sizeof(u64),sizeof(pattern),sizeof(before_stat),sizeof(uts)};emit(header,sizeof(header));emit(uts,sizeof(uts));
 for(u64 i=0;i<head[2];i++){read_exact(input,&q,sizeof(q));one(i);}
 unsigned char extra;need(call(0,input,(long)&extra,1,0,0,0)==0,"input-extra");if(guest)need(call(3,input,0,0,0,0,0)==0,"input-close");
 emit("NBEND001",8);text("HEPTAKERNEL_NONBLOCK_REFERENCE COMPLETE\n");finish(1);}
__asm__(".global _start\n.type _start,@function\n_start:\nxor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");


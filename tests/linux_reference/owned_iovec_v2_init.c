/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent raw x86-64 preadv2/pwritev2 collector. No expected results are input. */
typedef unsigned long u64;
#define P 4096UL
#define T 0x40200000UL
#define D 0x40210000UL
struct vec {u64 base,length;};
struct input {u64 nr,kind,offset,count,cursor,size,flags,thole,dhole,dreadonly,position,position_high,rw_flags,fd_high,nvec;struct vec v[1024];};
_Static_assert(sizeof(struct input)==16504,"input ABI");
static struct input q;
static unsigned char initial[4096],content[8192],uts[390];
static u64 st[32],fs[32];static int guest,ports;
static long call(long n,long a,long b,long c,long d,long e,long f){
 register long r10 __asm__("r10")=d;register long r8 __asm__("r8")=e;register long r9 __asm__("r9")=f;
 __asm__ volatile("syscall":"+a"(n):"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return n;}
static void zero(void *p,u64 n){unsigned char *a=p;while(n--)*a++=0;}
static void copy(void *p,const void *s,u64 n){unsigned char *a=p;const unsigned char *b=s;while(n--)*a++=*b++;}
static __attribute__((noreturn)) void finish(int ok){
 if(ports)__asm__ volatile("outl %%eax,%%dx"::"a"(ok?0x10:0x11),"d"((unsigned short)0xf4));
 if(!guest)call(60,ok?0:1,0,0,0,0,0);for(;;)call(34,0,0,0,0,0,0);}
static void text(const char *s){u64 n=0;while(s[n])n++;while(n){long r=call(1,guest?1:2,(long)s,n,0,0,0);if(r<=0)break;s+=r;n-=r;}}
static void need(int ok,const char *s){if(!ok){text("HEPTAKERNEL_IOVEC_V2_REFERENCE FAIL ");text(s);text("\n");finish(0);}}
static void emit(const void *s,u64 n){const unsigned char *p=s;if(guest){while(n--){__asm__ volatile("outb %0,$0xe8"::"a"(*p));p++;}}
 else while(n){long r=call(1,1,(long)p,n,0,0,0);need(r>0,"output");p+=r;n-=r;}}
static void read_exact(long fd,void *s,u64 n){unsigned char *p=s;while(n){long r=call(0,fd,(long)p,n,0,0,0);need(r>0,"input");p+=r;n-=r;}}
static void protect(u64 base,u64 page,u64 rights){need(call(10,base+page*P,P,rights,0,0,0)==0,"protect");}
static void fdpath(char *p,u64 fd){const char *s="/proc/self/fd/";unsigned i=0;while(s[i]){p[i]=s[i];i++;}char b[24];unsigned n=0;do{b[n++]=(char)('0'+fd%10);fd/=10;}while(fd);while(n)p[i++]=b[--n];p[i]=0;}
static void one(u64 index){
 need((q.nr==327||q.nr==328)&&q.kind<=2&&q.offset<=7&&q.nvec<=1024,"shape");
 need(q.size<=4096&&q.cursor<=0x7fffffffffffffffUL&&q.flags<=3&&q.thole<=6&&q.dhole<=3&&q.dreadonly<=3&&(q.fd_high&0xffffffffUL)==0,"bounds");
 need(call(9,T,6*P,3,0x100022,-1,0)==(long)T,"table-no-replace");need(call(9,D,3*P,3,0x100022,-1,0)==(long)D,"data-no-replace");
 for(u64 i=0;i<6*P;i++)((unsigned char *)T)[i]=(unsigned char)(0xa5+29*i);
 for(u64 i=0;i<3*P;i++)((unsigned char *)D)[i]=(unsigned char)(0x35+29*i);
 copy((void *)(T+q.offset),q.v,q.nvec*16);
 if(q.thole)protect(T,q.thole-1,0);if(q.flags&2)for(u64 i=0;i<6;i++)protect(T,i,1);
 if(q.dhole)protect(D,q.dhole-1,0);if(q.dreadonly)protect(D,q.dreadonly-1,1);
 for(u64 i=0;i<q.size;i++)initial[i]=(unsigned char)(97+13*i);
 long control=call(319,(long)"owned-iovec-v2-reference",1,0,0,0,0);need(control>=0,"memfd");
 need(call(1,control,(long)initial,q.size,0,0,0)==(long)q.size,"seed");
 char path[48];fdpath(path,(u64)control);long mode=q.kind==1?(q.nr==327?1:0):2;if(q.flags&1)mode|=1024;
 long fd=call(257,-100,(long)path,mode,0,0,0);need(fd>=0,"reopen");
 need(call(8,fd,q.cursor,0,0,0,0)==(long)q.cursor,"seek");
 zero(fs,sizeof(fs));need(call(138,fd,(long)fs,0,0,0,0)==0,"statfs");
 u64 rawfd=q.kind==2?~0UL:((u64)fd|q.fd_high);
 long before_flags=call(72,fd,3,0,0,0,0);need(before_flags>=0,"flags-before");
 long result=call(q.nr,rawfd,T+q.offset,q.count,q.position,q.position_high,q.rw_flags);
 long after_flags=call(72,fd,3,0,0,0,0);need(after_flags>=0,"flags-after");
 long cursor=call(8,fd,0,1,0,0,0);need(cursor>=0,"cursor");
 zero(st,sizeof(st));need(call(5,fd,(long)st,0,0,0,0)==0,"stat");u64 size=st[6];need(size<=sizeof(content),"result-size");
 need(call(17,control,(long)content,size,0,0,0)==(long)size,"observe-file");
 need(call(10,T,6*P,3,0,0,0)==0&&call(10,D,3*P,3,0,0,0)==0,"observe-memory");
 u64 record[18]={index,q.nr,q.kind,q.count,q.cursor,q.size,q.position,q.position_high,q.rw_flags,q.fd_high,(u64)result,(u64)cursor,size,fs[0],6*P,3*P,(u64)before_flags,(u64)after_flags};
 emit(record,sizeof(record));emit((void *)T,6*P);emit((void *)D,3*P);emit(content,size);
 need(call(3,fd,0,0,0,0,0)==0&&call(3,control,0,0,0,0,0)==0,"close");
 need(call(11,T,6*P,0,0,0,0)==0&&call(11,D,3*P,0,0,0,0)==0,"unmap");}
__attribute__((noreturn)) void probe_main(void){
 guest=call(39,0,0,0,0,0,0)==1;long input=0;
 if(guest){long console=call(257,-100,(long)"/dev/console",2,0,0,0);if(console<0)finish(0);
  for(int i=0;i<3;i++)need(call(33,console,i,0,0,0,0)==i,"console");if(console>2)need(call(3,console,0,0,0,0,0)==0,"console-close");
  need(call(173,0xf4,4,1,0,0,0)==0,"exit-port");ports=1;need(call(173,0xe8,1,1,0,0,0)==0,"data-port");
  need(call(165,(long)"proc",(long)"/proc",(long)"proc",0,0,0)==0,"proc");input=call(257,-100,(long)"/cases.bin",0,0,0,0);need(input>=0,"cases");}
 need(call(63,(long)uts,0,0,0,0,0)==0,"uname");u64 head[5];read_exact(input,head,sizeof(head));const char magic[8]="PV2REQ01";
 for(unsigned i=0;i<8;i++)need(((unsigned char *)head)[i]==(unsigned char)magic[i],"magic");
 need(head[1]==1&&head[2]>0&&head[2]<=256&&head[3]==sizeof(q)&&head[4]==0,"header");
 emit("PV2OBS01",8);u64 header[6]={1,head[2],sizeof(q),6*P,3*P,sizeof(uts)};emit(header,sizeof(header));emit(uts,sizeof(uts));
 for(u64 i=0;i<head[2];i++){read_exact(input,&q,sizeof(q));one(i);}
 unsigned char extra;need(call(0,input,(long)&extra,1,0,0,0)==0,"input-extra");if(guest)need(call(3,input,0,0,0,0,0)==0,"input-close");
 emit("PV2END01",8);text("HEPTAKERNEL_IOVEC_V2_REFERENCE COMPLETE\n");finish(1);}
__asm__(".global _start\n.type _start,@function\n_start:\nxor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");

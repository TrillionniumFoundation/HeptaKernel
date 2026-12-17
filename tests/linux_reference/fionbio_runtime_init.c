/* SPDX-License-Identifier: GPL-2.0-only */
/* Input-only Linux FIONBIO histories with exact mapped pointers and actual exit60. */
typedef unsigned long u64;
typedef long i64;
struct request { u64 nr,di,si,dx,r10,r8,r9,action; };
_Static_assert(sizeof(struct request)==64,"request ABI");
static struct request requests[64];
static unsigned char payload[2][4096],code_page[4096],uts[390];
static unsigned char *const memory=(unsigned char *)0x600000UL;
static unsigned char *const code=(unsigned char *)0x40000000UL;
static unsigned char *const owned=(unsigned char *)0x40004000UL;
static u64 header[7],final_fds[8][3];
static long output=1;
static long raw(long n,long a,long b,long c,long d,long e,long f){
 register long t __asm__("r10")=d;
 register long u __asm__("r8")=e;
 register long v __asm__("r9")=f;
 __asm__ volatile("syscall":"+a"(n):"D"(a),"S"(b),"d"(c),"r"(t),"r"(u),"r"(v):"rcx","r11","memory");
 return n;
}
static __attribute__((noreturn)) void failed(void){
 raw(60,125,0,0,0,0,0);
 for(;;){}
}
static void need(int value){if(!value)failed();}
static void read_exact(long fd,void *p,u64 n){
 unsigned char *b=p;
 while(n){long got=raw(0,fd,(long)b,n,0,0,0);need(got>0);b+=got;n-=(u64)got;}
}
static void write_exact(long fd,const void *p,u64 n){
 const unsigned char *b=p;
 while(n){long got=raw(1,fd,(long)b,n,0,0,0);need(got>0);b+=got;n-=(u64)got;}
}
static void emit(const void *p,u64 n){write_exact(output,p,n);}
static void pattern(u64 index,u64 action){
 for(u64 j=0;j<4096;j++)memory[j]=(unsigned char)(index+0x31);
 const unsigned char a[8]={'a','l','p','h','a',0,0,0};
 const unsigned char b[8]={'b','e','t','a',0,0,0,0};
 for(unsigned j=0;j<8;j++){memory[32+j]=a[j];memory[64+j]=b[j];}
 memory[30]='/';memory[31]='/';
 need(action<=0xffffffffUL);
 for(unsigned j=0;j<4;j++){
  unsigned char value=(unsigned char)(action>>(8*j));
  memory[128+j]=value;owned[16380+j]=value;
 }
}
static long pointer(u64 value){
 need(value>=0x600000UL&&value<0x601000UL);
 return (long)value;
}
static void seed(const char *name,unsigned which,u64 count){
 long fd=raw(257,-100,(long)name,1|64|128|512,0600,0,0);
 need(fd>=0);write_exact(fd,payload[which],count);
 need(raw(3,fd,0,0,0,0,0)==0);
}
static void fixed_windows(void){
 /* MAP_FIXED_NOREPLACE refuses collisions without replacing any existing map. */
 need(raw(9,0x600000,8192,3,0x100022,-1,0)==0x600000);
 need(raw(9,0x40000000,4096,3,0x100022,-1,0)==0x40000000);
 need(raw(9,0x40004000,16384,3,0x100022,-1,0)==0x40004000);
 for(unsigned j=0;j<4096;j++)code[j]=code_page[j];
 need(raw(10,0x601000,4096,1,0,0,0)==0);
 need(raw(10,0x40000000,4096,5,0,0,0)==0);
}
static void preserve_output(void){
 long minimum=128;
 for(u64 attempt=0;attempt<=header[1];attempt++){
  long fd=raw(72,1,1030,minimum,0,0,0);need(fd>=minimum);
  int collision=0;
  for(u64 j=0;j<header[1];j++){
   unsigned nr=(unsigned)requests[j].nr;
   if((unsigned)requests[j].di==(unsigned)fd)collision=1;
   if(nr==33&&(unsigned)requests[j].si==(unsigned)fd)collision=1;
  }
  if(!collision){output=fd;return;}
  need(raw(3,fd,0,0,0,0,0)==0);minimum=fd+1;
 }
 failed();
}
static long execute(const struct request *q){
 u64 nr=(unsigned)q->nr;
 long a=(long)q->di,b=(long)q->si;
 need(q->action<=0xffffffffUL);
 if(nr==2)a=pointer(q->di);
 else if(nr==257)b=pointer(q->si);
 else if(nr==0||nr==1||nr==17||nr==18){
  b=pointer(q->si);need(q->dx<=4096-(q->si-0x600000UL));
 }else need(nr==3||nr==8||nr==9||nr==32||nr==33||nr==72||nr==77||nr==16);
 /* ioctl preserves the complete original64 user pointer, including faults. */
 return raw((long)q->nr,a,b,(long)q->dx,(long)q->r10,(long)q->r8,(long)q->r9);
}
__attribute__((noreturn)) void probe_main(void){
 unsigned char magic[8],extra;
 read_exact(0,magic,8);read_exact(0,header,sizeof(header));
 const unsigned char wanted[8]={'F','I','O','R','E','Q','0','1'};
 for(unsigned j=0;j<8;j++)need(magic[j]==wanted[j]);
 need(header[0]==1&&header[1]>=3&&header[1]<=64&&header[2]==64);
 need(header[3]>0&&header[3]<=4096&&header[4]>0&&header[4]<=4096);
 need(header[5]==4096&&header[6]==4096);
 read_exact(0,requests,header[1]*sizeof(struct request));
 read_exact(0,payload[0],header[3]);read_exact(0,payload[1],header[4]);
 read_exact(0,code_page,sizeof(code_page));
 need(raw(0,0,(long)&extra,1,0,0,0)==0);
 need(raw(63,(long)uts,0,0,0,0,0)==0);
 fixed_windows();seed("alpha",0,header[3]);seed("beta",1,header[4]);
 /* Preserve the observation pipe outside the bounded 0..7 descriptor domain. */
 preserve_output();
 for(unsigned fd=0;fd<8;fd++)raw(3,fd,0,0,0,0,0);
 emit("FIOOBS01",8);
 u64 observed[7]={1,header[1],header[1]-1,64,4096,390,8};
 emit(observed,sizeof(observed));emit(uts,sizeof(uts));
 need(requests[0].nr==9&&requests[0].di==0&&requests[0].si==(header[1]-1)*4096);
 for(u64 index=0;index<header[1]-1;index++){
  pattern(index,requests[index].action);long result=execute(&requests[index]);
  emit(&index,sizeof(index));emit(&requests[index],sizeof(struct request));
  emit(&result,sizeof(result));emit(memory,4096);
 }
 const struct request *last=&requests[header[1]-1];
 need(last->nr==60&&(last->di&255)<=124&&last->si==0&&last->dx==0);
 need(last->r10==0&&last->r8==0&&last->r9==0);
 pattern(header[1]-1,last->action);
 for(unsigned fd=0;fd<8;fd++){
  final_fds[fd][0]=(u64)raw(72,fd,3,0,0,0,0);
  final_fds[fd][1]=(u64)raw(72,fd,1,0,0,0,0);
  final_fds[fd][2]=(u64)raw(8,fd,0,1,0,0,0);
 }
 emit("FIOTERM1",8);emit(last,sizeof(*last));
 emit(final_fds,sizeof(final_fds));emit(memory,4096);
 emit(memory+4096,4096);emit(code,4096);emit(owned+16380,4);
 emit("FIOEND01",8);
 /* The observer ends by actually executing the same requested exit syscall. */
 raw((long)last->nr,(long)last->di,0,0,0,0,0);
 failed();
}
__asm__(".global _start\n.type _start,@function\n_start:\nxor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");
